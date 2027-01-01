//! Opt-in Nydus workload placement. This pure patch generator runs before Pod creation.
//! It does not inject host sockets, proxy credentials, privileged sidecars or service accounts.
//! The operator supplies a release-allowlisted policy and a trusted admission namespace.
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::BTreeSet;

/// Operator-controlled policy; not read from Pod annotations.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub namespace: String,
    pub runtime_class: String,
    pub allowed_images: BTreeSet<String>,
}

const OPT_IN: &str = "webfold.ai/delivery";
const NODE_LABEL: &str = "d7y.io/nydus-snapshotter";

fn valid_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 63
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && s.as_bytes()[0].is_ascii_alphanumeric()
        && s.as_bytes()[s.len() - 1].is_ascii_alphanumeric()
}

fn pinned_image(image: &str) -> bool {
    let Some((name, digest)) = image.rsplit_once("@sha256:") else {
        return false;
    };
    !name.is_empty()
        && name.contains('/')
        && !name.contains('@')
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-/:".contains(&b))
        && digest.len() == 64
        && digest
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Return an RFC 6902 patch (empty if unannotated/already placed). Errors
/// must be treated as admission denials for opted-in Pods, never as a fallback.
pub fn patch(policy: &Policy, namespace: &str, pod: &Value) -> Result<Vec<Value>, String> {
    if !valid_name(&policy.namespace)
        || !valid_name(&policy.runtime_class)
        || policy.allowed_images.is_empty()
        || !policy.allowed_images.iter().all(|i| pinned_image(i))
    {
        return Err("invalid workload policy".into());
    }
    if pod["apiVersion"] != "v1" || pod["kind"] != "Pod" {
        return Err("not a v1 Pod".into());
    }
    if pod["metadata"]["annotations"][OPT_IN].is_null() {
        return Ok(Vec::new());
    }
    if pod["metadata"]["annotations"][OPT_IN] != "nydus" {
        return Err("unknown delivery mode".into());
    }
    if namespace != policy.namespace
        || pod["metadata"]
            .get("namespace")
            .is_some_and(|n| n != namespace)
    {
        return Err("workload namespace not allowed".into());
    }
    let spec = pod["spec"].as_object().ok_or("missing Pod spec")?;
    if spec.contains_key("nodeName") {
        return Err("prebound Pods cannot use delivery placement".into());
    }
    let mut count = 0;
    for field in ["containers", "initContainers", "ephemeralContainers"] {
        if let Some(value) = spec.get(field) {
            let containers = value.as_array().ok_or("invalid container list")?;
            if field == "containers" {
                count = containers.len();
            }
            for container in containers {
                let image = container["image"]
                    .as_str()
                    .ok_or("missing container image")?;
                if !pinned_image(image) || !policy.allowed_images.contains(image) {
                    return Err("image is not a digest-pinned allowed release".into());
                }
            }
        }
    }
    if count == 0 {
        return Err("Pod has no application containers".into());
    }
    let mut patch = Vec::new();
    match spec.get("runtimeClassName") {
        Some(value) if value != &policy.runtime_class => {
            return Err("conflicting runtime class".into());
        }
        Some(_) => {}
        None => patch
            .push(json!({"op":"add","path":"/spec/runtimeClassName","value":policy.runtime_class})),
    }
    match spec.get("nodeSelector") {
        Some(v) => {
            let selector = v.as_object().ok_or("invalid node selector")?;
            match selector.get(NODE_LABEL) {
                Some(value) if value != "true" => return Err("conflicting snapshotter node selector".into()),
                Some(_) => {}
                None => patch.push(json!({"op":"add","path":"/spec/nodeSelector/d7y.io~1nydus-snapshotter","value":"true"})),
            }
        }
        None => patch
            .push(json!({"op":"add","path":"/spec/nodeSelector","value":{(NODE_LABEL):"true"}})),
    }
    Ok(patch)
}

/// Parse a trusted policy and Pod JSON, returning a Kubernetes-compatible patch.
pub fn patch_json(policy: &str, namespace: &str, pod: &str) -> Result<String, String> {
    let policy: Policy =
        serde_json::from_str(policy).map_err(|e| format!("delivery policy: {e}"))?;
    let pod: Value = serde_json::from_str(pod).map_err(|e| format!("Pod JSON: {e}"))?;
    serde_json::to_string(&patch(&policy, namespace, &pod)?).map_err(|e| e.to_string())
}

/// Build an AdmissionReview response, ready for an authenticated Kubernetes
/// admission transport. The encoder must produce RFC 4648 standard base64.
/// Untrusted Pod fields never determine the trusted request namespace.
pub fn admission_review(
    policy: &Policy,
    review: &Value,
    encode: impl Fn(&[u8]) -> String,
) -> Result<Value, String> {
    if review["apiVersion"] != "admission.k8s.io/v1" || review["kind"] != "AdmissionReview" {
        return Err("not an admission.k8s.io/v1 AdmissionReview".into());
    }
    let request = &review["request"];
    let uid = request["uid"]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or("missing admission UID")?;
    let decision = (|| {
        if request["operation"] != "CREATE"
            || request["kind"] != json!({"group":"","version":"v1","kind":"Pod"})
            || request["resource"] != json!({"group":"","version":"v1","resource":"pods"})
            || request.get("subResource").is_some_and(|r| r != "")
        {
            return Err("unsupported admission request".to_owned());
        }
        let namespace = request["namespace"]
            .as_str()
            .ok_or("missing trusted namespace")?;
        patch(policy, namespace, &request["object"])
    })();
    let response = match decision {
        Ok(changes) if changes.is_empty() => json!({"uid":uid,"allowed":true}),
        Ok(changes) => {
            json!({"uid":uid,"allowed":true,"patchType":"JSONPatch","patch":encode(&serde_json::to_vec(&changes).map_err(|e|e.to_string())?)})
        }
        Err(reason) => json!({"uid":uid,"allowed":false,"status":{"code":403,"message":reason}}),
    };
    Ok(json!({"apiVersion":"admission.k8s.io/v1","kind":"AdmissionReview","response":response}))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture() -> (Policy, Value) {
        let image = format!("registry.example.test/team/app@sha256:{}", "a".repeat(64));
        let policy = Policy {
            namespace: "tenant-a".into(),
            runtime_class: "nydus".into(),
            allowed_images: [image.clone()].into(),
        };
        let pod = json!({"apiVersion":"v1","kind":"Pod","metadata":{"namespace":"tenant-a","annotations":{(OPT_IN):"nydus"}},"spec":{"containers":[{"name":"app","image":image}]}});
        (policy, pod)
    }
    #[test]
    fn keeps_policy_and_never_injects_privileged_resources() {
        let (policy, mut pod) = fixture();
        let changes = patch(&policy, "tenant-a", &pod).unwrap();
        assert_eq!(
            changes,
            vec![
                json!({"op":"add","path":"/spec/runtimeClassName","value":"nydus"}),
                json!({"op":"add","path":"/spec/nodeSelector","value":{(NODE_LABEL):"true"}})
            ]
        );
        pod["spec"]["runtimeClassName"] = json!("nydus");
        pod["spec"]["nodeSelector"] = json!({(NODE_LABEL):"true","custom":"preserved"});
        assert!(patch(&policy, "tenant-a", &pod).unwrap().is_empty());
        assert_eq!(pod["spec"]["nodeSelector"]["custom"], "preserved");
    }
    #[test]
    fn denies_namespace_tag_init_image_conflict_and_prebinding() {
        let (policy, mut pod) = fixture();
        assert!(patch(&policy, "tenant-b", &pod).is_err());
        pod["spec"]["initContainers"] = json!([{"image":"registry.example.test/untrusted:latest"}]);
        assert!(patch(&policy, "tenant-a", &pod).is_err());
        pod["spec"]
            .as_object_mut()
            .unwrap()
            .remove("initContainers");
        pod["spec"]["runtimeClassName"] = json!("runc");
        assert!(patch(&policy, "tenant-a", &pod).is_err());
        pod["spec"]
            .as_object_mut()
            .unwrap()
            .remove("runtimeClassName");
        pod["spec"]["nodeSelector"] = json!({(NODE_LABEL):"false"});
        assert!(patch(&policy, "tenant-a", &pod).is_err());
        pod["spec"].as_object_mut().unwrap().remove("nodeSelector");
        pod["spec"]["nodeName"] = json!("arbitrary-node");
        assert!(patch(&policy, "tenant-a", &pod).is_err());
    }
    #[test]
    fn unannotated_pod_is_not_mutated_and_existing_selectors_preserved() {
        let (policy, mut pod) = fixture();
        pod["spec"]["nodeSelector"] = json!({"existing":"value"});
        let changes = patch(&policy, "tenant-a", &pod).unwrap();
        assert_eq!(
            changes[1]["path"],
            "/spec/nodeSelector/d7y.io~1nydus-snapshotter"
        );
        pod["metadata"]["annotations"] = json!({});
        assert!(patch(&policy, "tenant-a", &pod).unwrap().is_empty());
    }
    #[test]
    fn admission_binds_trusted_namespace_and_echoes_uid() {
        let (policy, pod) = fixture();
        let mut review = json!({"apiVersion":"admission.k8s.io/v1","kind":"AdmissionReview","request":{
            "uid":"request-1","namespace":"tenant-a","operation":"CREATE",
            "kind":{"group":"","version":"v1","kind":"Pod"},
            "resource":{"group":"","version":"v1","resource":"pods"},"object":pod}});
        let encode = |bytes: &[u8]| String::from_utf8(bytes.to_vec()).unwrap();
        let response = admission_review(&policy, &review, encode).unwrap();
        assert_eq!(response["response"]["uid"], "request-1");
        assert_eq!(response["response"]["allowed"], true);
        assert_eq!(response["response"]["patchType"], "JSONPatch");
        assert_eq!(
            serde_json::from_str::<Vec<Value>>(response["response"]["patch"].as_str().unwrap())
                .unwrap()
                .len(),
            2
        );
        review["request"]["namespace"] = json!("tenant-b");
        let denied = admission_review(&policy, &review, encode).unwrap();
        assert_eq!(denied["response"]["allowed"], false);
        assert!(denied["response"].get("patch").is_none());
    }
}
