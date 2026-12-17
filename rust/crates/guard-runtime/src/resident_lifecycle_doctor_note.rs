//! Human-readable doctor projection of the bounded lifecycle journal.

use serde::Serialize;

use super::LifecycleHealth;

#[derive(Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub(crate) enum DoctorLifecycleNote {
    Line {
        text: String,
    },
    Panel {
        title: &'static str,
        tone: &'static str,
        lines: Vec<String>,
    },
}

impl LifecycleHealth {
    pub(crate) fn doctor_note(&self) -> Option<DoctorLifecycleNote> {
        let bands = [
            self.cold_starts_within_1s,
            self.cold_starts_within_5s,
            self.cold_starts_slower,
        ];
        let cold_starts = bands.iter().any(|&band| band != 0).then(|| {
            format!(
                "Cold starts: {} ready within 1 second, {} within 5 seconds, {} slower.",
                bands[0], bands[1], bands[2]
            )
        });
        let (title, lead) = match self.state {
            "critical" => (
                "Native runtime not restarting",
                "Guard's runtime stopped being restarted today: the last thing its journal recorded was the restart budget refusing a start, so nothing of this runtime came back up after it.",
            ),
            "degraded" => (
                "Native runtime unhealthy today",
                "Guard's runtime has not been healthy today: runs have been ending badly and starting again, which a report taken at any one moment does not show.",
            ),
            "healthy" => {
                return cold_starts.map(|bands| DoctorLifecycleNote::Line {
                    text: format!("Native runtime, last 24 hours. {bands}"),
                });
            }
            _ => return None,
        };
        let mut lines = vec![
            lead.to_owned(),
            format!(
                "Last 24 hours: {} starts, {} ended cleanly, {} failed, {} stopped early, {} starts refused.",
                self.starts, self.orderly_exits, self.failed_exits, self.premature_exits, self.refused_starts
            ),
        ];
        lines.extend(cold_starts);
        if !self.last_event.is_empty() {
            let ago = match self.last_event_age_seconds {
                seconds @ 0..=59 => format!("{seconds}s ago"),
                seconds @ 60..=3599 => format!("{}m ago", seconds / 60),
                seconds => format!("{}h ago", seconds / 3600),
            };
            lines.push(format!("Last event: {}, {ago}.", self.last_event));
        }
        lines.push(
            "This is the day behind the install, not what is up now: run `hol-guard runtime status` for that, or `hol-guard doctor --repair`."
                .to_owned(),
        );
        Some(DoctorLifecycleNote::Panel {
            title,
            tone: self.state,
            lines,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, to_value};

    fn health(state: &'static str) -> LifecycleHealth {
        LifecycleHealth {
            state,
            starts: 7,
            orderly_exits: 3,
            failed_exits: 3,
            premature_exits: 1,
            refused_starts: 0,
            cold_starts_within_1s: 0,
            cold_starts_within_5s: 0,
            cold_starts_slower: 0,
            last_event: "exited_failed",
            last_event_age_seconds: 120,
            window_age_seconds: 7200,
        }
    }

    #[test]
    fn healthy_day_is_quiet_unless_a_cold_start_was_counted() {
        let mut journal = health("healthy");
        assert!(journal.doctor_note().is_none());
        journal.cold_starts_within_1s = 5;
        journal.cold_starts_within_5s = 1;
        journal.cold_starts_slower = 1;
        assert_eq!(
            to_value(journal.doctor_note()).unwrap(),
            json!({
                "kind": "line",
                "text": "Native runtime, last 24 hours. Cold starts: 5 ready within 1 second, 1 within 5 seconds, 1 slower.",
            })
        );
    }

    #[test]
    fn a_degraded_day_names_counts_and_coarse_age() {
        let journal = health("degraded");
        let note = to_value(journal.doctor_note()).unwrap();
        assert_eq!(note["kind"], "panel");
        assert_eq!(note["tone"], "degraded");
        assert_eq!(note["title"], "Native runtime unhealthy today");
        assert_eq!(note["lines"][1], "Last 24 hours: 7 starts, 3 ended cleanly, 3 failed, 1 stopped early, 0 starts refused.");
        assert_eq!(note["lines"][2], "Last event: exited_failed, 2m ago.");
    }

    #[test]
    fn critical_note_can_have_no_last_event() {
        let mut journal = health("critical");
        journal.last_event = "";
        let note = to_value(journal.doctor_note()).unwrap();
        assert_eq!(note["tone"], "critical");
        assert_eq!(note["title"], "Native runtime not restarting");
        assert_eq!(note["lines"].as_array().unwrap().len(), 3);
    }
}
