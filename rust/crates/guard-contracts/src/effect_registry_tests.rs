use super::*;
use crate::effect_model::{EffectArea, EffectConditionV1, EffectTargetKind};

fn built_in_classes() -> Vec<EffectClassV1> {
    let document: EffectRegistryV1 = serde_json::from_str(BUILT_IN).expect("registry");
    document.classes
}

fn contributed(id: &str) -> EffectClassV1 {
    let mut class = EffectRegistry::built_in()
        .get(id)
        .cloned()
        .expect("built-in class");
    class.source = EffectClassSource::Contribution;
    class
}

fn compile_one(class: EffectClassV1) -> Result<EffectRegistry, RegistryError> {
    EffectRegistry::compile(&built_in_classes(), &[class])
}

#[test]
fn the_shipped_registry_compiles_with_unique_ids() {
    let registry = EffectRegistry::built_in();
    assert_eq!(registry.len(), built_in_classes().len());
    assert!(registry.get("unknown").is_some());
    assert!(registry
        .classes()
        .all(|c| c.source == EffectClassSource::BuiltIn));
    assert_eq!(registry.digest(), registry.clone().digest());
}

#[test]
fn every_outbox_push_class_is_in_the_registry() {
    let registry = EffectRegistry::built_in();
    for id in [
        "git.push.routine",
        "git.push.secret-literal",
        "git.push.credential-file",
        "git.push.workflow-change",
        "git.push.force",
        "git.push.protected",
        "git.push.tag",
        "git.push.delete-ref",
        "git.push.foreign-remote",
    ] {
        assert!(registry.get(id).is_some(), "{id}");
    }
    assert_eq!(
        registry.tier("git.push.routine"),
        EffectTier::RoutineCrossing
    );
    assert_eq!(registry.tier("git.push.force"), EffectTier::HeldCrossing);
    assert_eq!(registry.tier("git.push.known-secret"), EffectTier::Denied);
}

#[test]
fn an_id_the_registry_does_not_hold_takes_the_unknown_tier() {
    let registry = EffectRegistry::built_in();
    assert_eq!(registry.tier("git.push.invented"), EffectTier::HeldCrossing);
    assert_eq!(registry.tier("not a class id"), EffectTier::HeldCrossing);
}

#[test]
fn the_built_in_set_must_hold_unknown_once_and_unique_ids() {
    let mut classes = built_in_classes();
    classes.retain(|c| !c.id.is_unknown());
    assert_eq!(
        EffectRegistry::compile(&classes, &[]),
        Err(RegistryError::MissingUnknown)
    );
    let mut classes = built_in_classes();
    classes.push(classes[0].clone());
    assert!(matches!(
        EffectRegistry::compile(&classes, &[]),
        Err(RegistryError::Duplicate(_))
    ));
    let mut classes = built_in_classes();
    classes[0].source = EffectClassSource::Contribution;
    assert!(matches!(
        EffectRegistry::compile(&classes, &[]),
        Err(RegistryError::Source(_))
    ));
}

#[test]
fn a_contribution_may_tighten_a_built_in_class() {
    let mut class = contributed("cloud.read");
    class.tier = EffectTier::HeldCrossing;
    class.conditions.push(EffectConditionV1 {
        id: "provider-review".to_owned(),
        summary: "The provider asked for review.".to_owned(),
    });
    let registry = compile_one(class).expect("tightened");
    assert_eq!(registry.tier("cloud.read"), EffectTier::HeldCrossing);
}

#[test]
fn a_contribution_cannot_lower_a_built_in_class() {
    let mut class = contributed("git.push.force");
    class.tier = EffectTier::RoutineCrossing;
    assert_eq!(
        compile_one(class),
        Err(RegistryError::Lowers("git.push.force".to_owned()))
    );
    let mut class = contributed("git.push.known-secret");
    class.tier = EffectTier::HeldCrossing;
    assert!(matches!(compile_one(class), Err(RegistryError::Lowers(_))));
    let mut class = contributed("unknown");
    class.tier = EffectTier::RoutineCrossing;
    assert!(matches!(
        compile_one(class),
        Err(RegistryError::Class(_, _))
    ));
}

#[test]
fn a_contribution_cannot_redefine_a_built_in_class() {
    let mut class = contributed("git.push.routine");
    class.conditions.retain(|c| c.id != "no-known-secret");
    assert!(matches!(
        compile_one(class),
        Err(RegistryError::Redefines(_))
    ));
    let mut class = contributed("git.push.force");
    class.relaxable = true;
    assert!(matches!(
        compile_one(class),
        Err(RegistryError::Redefines(_))
    ));
    let mut class = contributed("cloud.read");
    class.area = EffectArea::Message;
    assert!(matches!(
        compile_one(class),
        Err(RegistryError::Redefines(_))
    ));
    let mut class = contributed("cloud.read");
    class.target = EffectTargetKind::Audience;
    assert!(matches!(
        compile_one(class),
        Err(RegistryError::Redefines(_))
    ));
}

#[test]
fn a_contributed_class_cannot_grant_authority() {
    let mut class = contributed("cloud.read");
    class.id = EffectClassId::try_from("cloud.read.reports".to_owned()).expect("id");
    assert_eq!(
        compile_one(class.clone()),
        Err(RegistryError::GrantsAuthority(
            "cloud.read.reports".to_owned()
        ))
    );
    class.tier = EffectTier::HeldCrossing;
    class.relaxable = true;
    assert!(matches!(
        compile_one(class.clone()),
        Err(RegistryError::GrantsAuthority(_))
    ));
    class.relaxable = false;
    let registry = compile_one(class).expect("a new held class");
    assert_eq!(
        registry.tier("cloud.read.reports"),
        EffectTier::HeldCrossing
    );
}

#[test]
fn a_contribution_must_say_it_is_one_and_appear_once() {
    let mut class = contributed("cloud.read");
    class.tier = EffectTier::HeldCrossing;
    let mut built_in = class.clone();
    built_in.source = EffectClassSource::BuiltIn;
    assert!(matches!(
        compile_one(built_in),
        Err(RegistryError::Source(_))
    ));
    assert!(matches!(
        EffectRegistry::compile(&built_in_classes(), &[class.clone(), class]),
        Err(RegistryError::Duplicate(_))
    ));
}

#[test]
fn a_registry_document_with_unknown_fields_does_not_compile() {
    let mut value: serde_json::Value = serde_json::from_str(BUILT_IN).expect("json");
    value["extra"] = serde_json::json!(true);
    assert_eq!(
        EffectRegistry::from_documents(&value.to_string(), &[]),
        Err(RegistryError::Document)
    );
}
