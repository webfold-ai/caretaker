//! Execution lanes: the backends a build, test or workload can run on, behind one selection rule.
//!
//! Every lane is a runner crate behind the runner contract; this module only decides which one
//! is allowed and preferred. **youki (rootless OCI) is the default**; the others are explicit
//! choices or escalations.

use serde::{Deserialize, Serialize};

use crate::build::Trust;

/// A backend that can execute (and, for some artifact kinds, host) a workload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Lane {
    /// Rootless OCI runtime (`bedrock::bindings::youki`). The default.
    OciYouki,
    /// Docker CLI/daemon (lore-runner's `executor-oci` today). Shared root daemon: trusted work only.
    OciDocker,
    /// Kata Containers (QEMU or Cloud Hypervisor guest kernel).
    OciKata,
    /// Firecracker microVM.
    Firecracker,
    /// Cloud Hypervisor microVM.
    CloudHypervisor,
    /// hyperlight-unikraft micro-VM (snapshot/restore, default-deny). Early; needs KVM/MSHV.
    Hyperlight,
    /// Spin / WebAssembly component runtime.
    SpinWasm,
    /// LXC container on Proxmox. Shares the host kernel: trusted work only.
    ProxmoxLxc,
    /// Full QEMU VM on Proxmox (also the target of goldboot-built templates).
    ProxmoxQemu,
    /// Unikernel image (Unikraft/Nanos), shipped as an OCI artifact and run on a microVM.
    Unikernel,
}

/// How strongly a lane isolates a workload from the host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Isolation {
    /// Shares the host kernel with a privileged or shared daemon in the path.
    SharedKernel,
    /// Shares the host kernel but runs unprivileged in user namespaces with seccomp/landlock.
    UserNamespace,
    /// Language-level sandbox (WebAssembly).
    WasmSandbox,
    /// Separate guest kernel behind a hypervisor.
    HardwareVirtualised,
}

/// What a build produces, and so what a lane must be able to run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactKind {
    /// OCI image (also the transport for unikernels via a kraftkit-style artifact).
    OciImage,
    /// WebAssembly component (Spin app), published as an OCI artifact.
    WasmComponent,
    /// Bootable disk image (qcow2) that becomes a Proxmox template.
    VmImage,
    /// Unikernel image.
    UnikernelImage,
}

impl Lane {
    /// Preference order when nothing is requested: strongest-by-default first, youki ahead of all.
    pub const PREFERENCE: [Lane; 10] = [
        Lane::OciYouki,
        Lane::OciKata,
        Lane::Firecracker,
        Lane::CloudHypervisor,
        Lane::Hyperlight,
        Lane::SpinWasm,
        Lane::Unikernel,
        Lane::OciDocker,
        Lane::ProxmoxLxc,
        Lane::ProxmoxQemu,
    ];

    #[must_use]
    pub const fn isolation(self) -> Isolation {
        match self {
            Self::OciDocker | Self::ProxmoxLxc => Isolation::SharedKernel,
            Self::OciYouki => Isolation::UserNamespace,
            Self::SpinWasm => Isolation::WasmSandbox,
            Self::OciKata
            | Self::Firecracker
            | Self::CloudHypervisor
            | Self::Hyperlight
            | Self::ProxmoxQemu
            | Self::Unikernel => Isolation::HardwareVirtualised,
        }
    }

    /// Whether this lane can run the given artifact kind.
    #[must_use]
    pub const fn runs(self, kind: ArtifactKind) -> bool {
        match kind {
            ArtifactKind::OciImage => matches!(
                self,
                Self::OciYouki
                    | Self::OciDocker
                    | Self::OciKata
                    | Self::Firecracker
                    | Self::CloudHypervisor
                    | Self::ProxmoxLxc
            ),
            ArtifactKind::WasmComponent => matches!(self, Self::SpinWasm),
            ArtifactKind::VmImage => matches!(self, Self::ProxmoxQemu),
            ArtifactKind::UnikernelImage => {
                matches!(self, Self::Unikernel | Self::Hyperlight | Self::Firecracker)
            }
        }
    }

    /// Untrusted input (a fork PR, an unreviewed pipeline change) never runs on a shared-kernel
    /// lane: a container escape there is a host compromise.
    #[must_use]
    pub const fn allows(self, trust: Trust) -> bool {
        match trust {
            Trust::Trusted => true,
            Trust::Untrusted => !matches!(self.isolation(), Isolation::SharedKernel),
        }
    }

    /// Wire name, matching `lore-runner`'s `JobSpec::executor` strings where one exists.
    #[must_use]
    pub const fn wire_name(self) -> &'static str {
        match self {
            Self::OciYouki => "youki",
            Self::OciDocker => "oci",
            Self::OciKata => "kata",
            Self::Firecracker => "firecracker",
            Self::CloudHypervisor => "cloud-hypervisor",
            Self::Hyperlight => "hyperlight",
            Self::SpinWasm => "spin",
            Self::ProxmoxLxc => "lxc",
            Self::ProxmoxQemu => "qemu",
            Self::Unikernel => "unikernel",
        }
    }

    /// Parse a wire name (as used in runner labels and recipes).
    #[must_use]
    pub fn from_wire(s: &str) -> Option<Self> {
        Self::PREFERENCE.into_iter().find(|l| l.wire_name() == s)
    }
}

/// Why no lane could be chosen.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LaneError {
    #[error("lane {lane} cannot run {kind:?} artifacts")]
    WrongArtifact {
        lane: &'static str,
        kind: ArtifactKind,
    },
    #[error("lane {lane} is not allowed for untrusted input (shared kernel)")]
    UntrustedOnSharedKernel { lane: &'static str },
    #[error("lane {lane} is not available on this runner pool")]
    Unavailable { lane: &'static str },
    #[error("no available lane can run {kind:?} for {trust:?} input")]
    NoLane { kind: ArtifactKind, trust: Trust },
}

/// Pick the lane for a job.
///
/// A requested lane is honoured or rejected with the reason, never silently replaced: asking for
/// Firecracker and getting Docker would hide a weaker isolation. With no request the first
/// available, compatible lane in [`Lane::PREFERENCE`] wins.
pub fn select_lane(
    requested: Option<Lane>,
    kind: ArtifactKind,
    trust: Trust,
    available: &[Lane],
) -> Result<Lane, LaneError> {
    if let Some(lane) = requested {
        let name = lane.wire_name();
        if !lane.runs(kind) {
            return Err(LaneError::WrongArtifact { lane: name, kind });
        }
        if !lane.allows(trust) {
            return Err(LaneError::UntrustedOnSharedKernel { lane: name });
        }
        if !available.contains(&lane) {
            return Err(LaneError::Unavailable { lane: name });
        }
        return Ok(lane);
    }
    Lane::PREFERENCE
        .into_iter()
        .find(|l| available.contains(l) && l.runs(kind) && l.allows(trust))
        .ok_or(LaneError::NoLane { kind, trust })
}

#[cfg(test)]
mod tests {
    #![expect(clippy::unwrap_used, reason = "test assertions")]
    use super::*;

    const ALL: [Lane; 10] = Lane::PREFERENCE;

    #[test]
    fn youki_is_the_default_for_oci() {
        let l = select_lane(None, ArtifactKind::OciImage, Trust::Trusted, &ALL).unwrap();
        assert_eq!(l, Lane::OciYouki);
    }

    #[test]
    fn untrusted_never_lands_on_a_shared_kernel_lane() {
        // Only docker is available: the job must be refused, not downgraded.
        let r = select_lane(
            None,
            ArtifactKind::OciImage,
            Trust::Untrusted,
            &[Lane::OciDocker],
        );
        assert!(matches!(r, Err(LaneError::NoLane { .. })));
        let r = select_lane(
            Some(Lane::OciDocker),
            ArtifactKind::OciImage,
            Trust::Untrusted,
            &ALL,
        );
        assert!(matches!(r, Err(LaneError::UntrustedOnSharedKernel { .. })));
    }

    #[test]
    fn untrusted_falls_through_to_the_next_safe_lane() {
        let l = select_lane(
            None,
            ArtifactKind::OciImage,
            Trust::Untrusted,
            &[Lane::OciDocker, Lane::Firecracker],
        )
        .unwrap();
        assert_eq!(l, Lane::Firecracker);
    }

    #[test]
    fn a_requested_lane_is_never_silently_replaced() {
        let r = select_lane(
            Some(Lane::Firecracker),
            ArtifactKind::OciImage,
            Trust::Trusted,
            &[Lane::OciYouki],
        );
        assert_eq!(
            r,
            Err(LaneError::Unavailable {
                lane: "firecracker"
            })
        );
    }

    #[test]
    fn artifact_kinds_pick_their_own_lane() {
        let wasm = select_lane(None, ArtifactKind::WasmComponent, Trust::Untrusted, &ALL).unwrap();
        assert_eq!(wasm, Lane::SpinWasm);
        let vm = select_lane(None, ArtifactKind::VmImage, Trust::Trusted, &ALL).unwrap();
        assert_eq!(vm, Lane::ProxmoxQemu);
        let uk = select_lane(None, ArtifactKind::UnikernelImage, Trust::Untrusted, &ALL).unwrap();
        assert_eq!(uk, Lane::Firecracker);
    }

    #[test]
    fn a_lane_that_cannot_run_the_artifact_is_rejected() {
        let r = select_lane(
            Some(Lane::SpinWasm),
            ArtifactKind::OciImage,
            Trust::Trusted,
            &ALL,
        );
        assert!(matches!(r, Err(LaneError::WrongArtifact { .. })));
    }

    #[test]
    fn wire_names_round_trip() {
        for l in Lane::PREFERENCE {
            assert_eq!(Lane::from_wire(l.wire_name()), Some(l));
        }
        assert_eq!(Lane::from_wire("nope"), None);
    }

    #[test]
    fn every_lane_runs_at_least_one_artifact_kind() {
        for l in Lane::PREFERENCE {
            let kinds = [
                ArtifactKind::OciImage,
                ArtifactKind::WasmComponent,
                ArtifactKind::VmImage,
                ArtifactKind::UnikernelImage,
            ];
            assert!(kinds.into_iter().any(|k| l.runs(k)), "{l:?} runs nothing");
        }
    }
}
