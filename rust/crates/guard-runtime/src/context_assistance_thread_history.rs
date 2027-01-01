//! A follow-up question carries the conversation the same agents already had.
//! Only the dashboard can ask for it, for one named conversation that is over.
use super::*;

// Older questions drop out of the saved conversation and the prompt together.
const LIMIT: usize = 32 * 1024;

pub(super) fn earlier(
    engine: &Engine,
    network: &str,
    continues: Option<&str>,
    participants: &[(String, String)],
    plain: bool,
) -> Result<Vec<Value>, RuntimeError> {
    let Some(thread) = continues else {
        return Ok(Vec::new());
    };
    if !plain {
        return Err(RuntimeError::RequestInvalid);
    }
    carried(&inbox::previous(engine, network)?, thread, participants)
}

fn carried(
    prior: &Value,
    thread: &str,
    participants: &[(String, String)],
) -> Result<Vec<Value>, RuntimeError> {
    // Scopes resolve only while every agent still has the same open project.
    let scopes: Vec<_> = participants.iter().map(|(_, scope)| scope).collect();
    if prior["thread_id"] != thread || prior["follow_up_scopes"] != json!(scopes) {
        return Err(RuntimeError::ContextStale);
    }
    // A received note stays revocable, so answers that may quote it never travel.
    if participants.iter().any(|(s, _)| !s.starts_with("start:"))
        || prior.get("inbox_names").is_some()
        || prior["received_attachment"] == true
    {
        return Err(RuntimeError::ScopeDenied);
    }
    let mut rounds = prior["earlier"].as_array().cloned().unwrap_or_default();
    // A round that stopped early is asked again, so only what came before it stays.
    if prior["next"].is_null() {
        rounds.push(json!({"message":prior["message"],"replies":prior["replies"]}));
    }
    while !rounds.is_empty() && json!(rounds).to_string().len() > LIMIT {
        rounds.remove(0);
    }
    Ok(rounds)
}

pub(crate) fn latest_record(home: &std::path::Path, network: &str) -> Result<Value, RuntimeError> {
    let record = draft::transcript(home, &record_key(network))?;
    if record.is_null() {
        return Ok(Value::Null);
    }
    let apps = record["thread"]["participants"]
        .as_array()
        .ok_or(RuntimeError::ContextStale)?
        .iter()
        .map(Value::as_str)
        .collect::<Option<Vec<_>>>()
        .ok_or(RuntimeError::ContextStale)?;
    let device = record["device"].as_str().ok_or(RuntimeError::ScopeDenied)?;
    if record["network"] != network
        || !inbox::team_ids(home, network, device, &apps)
            .is_some_and(|ids| json!(ids) == record["ids"])
        || (apps.iter().any(|a| a.starts_with("inbox:"))
            && !crate::agent_network_local::draft_scope(home, network, device)
                .is_some_and(|owner| record["thread"]["inbox_selection"]["scope"] == owner))
    {
        return Ok(Value::Null);
    }
    Ok(record)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn team(session: &str) -> Vec<(String, String)> {
        vec![
            (format!("{session}codex"), "scope-a".into()),
            (format!("{session}omp"), "scope-b".into()),
        ]
    }

    fn finished() -> Value {
        json!({"thread_id":"first","message":"Plan dinners","follow_up_scopes":["scope-a","scope-b"],
            "replies":[{"app":"codex","text":"Soup"},{"app":"omp","text":"Soup, then wraps"}]})
    }

    #[test]
    fn a_follow_up_carries_each_earlier_question_and_answer() {
        let mut prior = finished();
        prior["earlier"] = json!([{"message":"Hello","replies":[]}]);
        let rounds = carried(&prior, "first", &team("start:")).unwrap();
        assert_eq!(rounds.len(), 2);
        assert_eq!(rounds[0]["message"], "Hello");
        assert_eq!(rounds[1]["message"], "Plan dinners");
        assert_eq!(rounds[1]["replies"], prior["replies"]);
    }

    #[test]
    fn a_follow_up_needs_the_same_conversation_and_agents() {
        let prior = finished();
        assert!(carried(&prior, "other", &team("start:")).is_err());
        assert!(carried(&prior, "first", &team("start:")[..1]).is_err());
        assert!(carried(&prior, "first", &team("session-")).is_err());
        assert!(carried(&Value::Null, "first", &team("start:")).is_err());
        let mut closed = prior;
        closed["follow_up_scopes"] = Value::Null;
        assert!(carried(&closed, "first", &team("start:")).is_err());
    }

    #[test]
    fn asking_an_unfinished_follow_up_again_keeps_only_the_rounds_before_it() {
        let mut prior = finished();
        prior["earlier"] = json!([{"message":"Hello","replies":[]}]);
        prior["next"] = json!("omp");
        let rounds = carried(&prior, "first", &team("start:")).unwrap();
        assert_eq!(json!(rounds), prior["earlier"]);
    }

    #[test]
    fn received_notes_and_linked_inboxes_never_travel() {
        for (key, value) in [
            ("received_attachment", json!(true)),
            ("inbox_names", json!(["Example"])),
        ] {
            let mut prior = finished();
            prior[key] = value;
            assert!(carried(&prior, "first", &team("start:")).is_err());
        }
    }

    #[test]
    fn the_oldest_questions_drop_out_first() {
        let mut prior = finished();
        prior["earlier"] = (0..20)
            .map(|n| json!({"message":n.to_string(),"replies":[{"app":"codex","text":"a".repeat(4096)}]}))
            .collect();
        let rounds = carried(&prior, "first", &team("start:")).unwrap();
        assert!(json!(rounds).to_string().len() <= LIMIT);
        assert!(rounds.len() > 2);
        assert_eq!(rounds.last().unwrap()["message"], "Plan dinners");
        assert_eq!(rounds[rounds.len() - 2]["message"], "19");
    }

    #[test]
    fn a_last_question_over_the_limit_is_left_out() {
        // Control characters take six bytes each once saved.
        let long = format!("x{}", "\u{1}".repeat(4095));
        let mut prior = finished();
        prior["message"] = json!(long);
        prior["replies"] = json!([{"app":"codex","text":long}]);
        assert!(carried(&prior, "first", &team("start:"))
            .unwrap()
            .is_empty());
    }
}
