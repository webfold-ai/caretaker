//! `caretakerctl policy`: the embedded merge-policy bundle (`validate`, `digest`) and the harness policy
//! artefact's change path (`keygen`, `check`, `sign`, `apply`, `show`, `load`; docs/policy.md).
//!
//! This file holds no policy: each subcommand is a call into `caretaker-harness-policy`, and the two older
//! ones into the embedded bundle loader. Exit codes: 0 when the command did what it says; 2 when it REFUSED
//! (a recorded refusal, a digest nothing is in force under, a copy that is not the signed bytes); 1 when it
//! could not run (a missing key, a malformed argument, an unreadable file). A check with findings exits 1.
//! Stdout carries the command's JSON; the log goes to stderr.

use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use caretaker_domain::harness_policy::{PolicyActor, PolicyReceipt, HARNESS_POLICY_PATH};
use caretaker_domain::identifier::PolicyReceiptId;
use caretaker_evidence::verify::Verifier;
use caretaker_evidence::Signer;
use caretaker_harness_policy::record::well_formed_digest;
use caretaker_harness_policy::{self as engine, EngineError, PolicyPaths, REFUSED_EXIT};
use clap::{Args, Subcommand};

/// The environment variable both bump CLIs read for the signing key file; the policy commands read it too.
pub const SIGNING_KEY_ENV: &str = "CARETAKERS_BUMP_SIGNING_KEY_FILE";

/// The actor a policy record is named under when `--principal` is not given.
pub const PRINCIPAL_ENV: &str = "CARETAKER_POLICY_PRINCIPAL";

const KEYS_DIR_ENV: &str = "CARETAKERCTL_KEYS_DIR";

/// Where the artefact is.
#[derive(Debug, Args)]
pub struct ArtefactArgs {
    /// The repository holding the artefact.
    #[arg(long, default_value = ".")]
    pub repo: PathBuf,
    /// The artefact, relative to the repository root.
    #[arg(long, default_value = HARNESS_POLICY_PATH)]
    pub file: PathBuf,
}

/// Who signs, and with which key.
#[derive(Debug, Args)]
pub struct SignerArgs {
    /// Who the record names: `service:<principal>` or `human_<handle>`. The signature is the proof; this is the name.
    #[arg(long, env = PRINCIPAL_ENV)]
    pub principal: Option<String>,
    /// File holding the stable signing seed (64 hex characters, mode 0400 or 0600). A policy record is never
    /// signed by a throwaway key.
    #[arg(long, env = SIGNING_KEY_ENV)]
    pub signing_key_file: Option<PathBuf>,
}

/// The keys the records must verify under.
#[derive(Debug, Args)]
pub struct KeysArgs {
    /// Directory of PEM-encoded public keys (`caretakerctl evidence pubkey --keys-dir` writes it).
    #[arg(long, env = KEYS_DIR_ENV)]
    pub keys_dir: Option<PathBuf>,
}

/// The harness policy artefact's change path.
#[derive(Debug, Subcommand)]
pub enum HarnessPolicyCmd {
    /// Check the harness policy artefact against its schema and its own tables: the pull-request stage. No
    /// signature, no repository state; exit 1 on a finding.
    Check {
        #[command(flatten)]
        artefact: ArtefactArgs,
    },
    /// Sign a reviewed artefact into the evidence stream with a stable key. Reviewed means GitHub (through
    /// `gh api`, from the repository's `origin`) shows the commit as the merge commit of a MERGED pull request,
    /// approved by a login other than its author, whose head holds the artefact's blob; the basis goes into
    /// the signed record. Anything else is refused and recorded (exit 2): a direct push, a subject that
    /// merely claims `(#N)`, a local merge, an unapproved pull request (`unreviewed-change`), or a forge that
    /// cannot be asked - no origin, not GitHub, `gh` failing, a token without the scope (`review-unverifiable`).
    Sign {
        #[command(flatten)]
        artefact: ArtefactArgs,
        #[command(flatten)]
        signer: SignerArgs,
    },
    /// Apply a signed, reviewed artefact and write the receipt. The same forge proof as `sign`, re-asked; a
    /// record nobody signed or signed under an untrusted key, and bytes that are not the signed bytes are each
    /// refused and recorded (exit 2).
    Apply {
        #[command(flatten)]
        artefact: ArtefactArgs,
        #[command(flatten)]
        signer: SignerArgs,
        #[command(flatten)]
        keys: KeysArgs,
    },
    /// Print the digest chain a receipt sits in, every link verified, and the verdict on the receipt's own
    /// record and copy. A tampered copy is named by byte (exit 2).
    Show {
        #[command(flatten)]
        artefact: ArtefactArgs,
        /// The receipt id (`polrec_…`).
        #[arg(long)]
        receipt: String,
        #[command(flatten)]
        keys: KeysArgs,
    },
    /// Generate the ML-DSA-87 signing key. The PRIVATE key (the 32-byte FIPS 204 seed) is written ONLY to
    /// `--private-key-file`, mode 0400, owner only: never printed, never logged, never inside a repository.
    /// The PUBLIC key (raw bytes, PEM) is printed and written for the anchor.
    Keygen {
        /// Where the private seed goes. Refused if it exists, or if it is inside a git working tree.
        #[arg(long)]
        private_key_file: PathBuf,
        /// Where the public key goes (default: `<private-key-file>.pub`).
        #[arg(long)]
        public_key_file: Option<PathBuf>,
    },
    /// The read API: the parsed document in force under a content digest, printed as JSON. What the deployed
    /// hook calls. Refuses (exit 2) a digest nothing is in force under, an unsigned or untrusted record, a
    /// broken chain, and an altered copy.
    Load {
        #[command(flatten)]
        artefact: ArtefactArgs,
        /// `sha256:<64 hex>` of the artefact bytes.
        #[arg(long)]
        digest: String,
        #[command(flatten)]
        keys: KeysArgs,
    },
}

/// Write the private seed to exactly one operator-named path: a new file, mode 0400, owner only, and
/// never inside a git working tree (a private key in a repository is a leak waiting for a push).
fn write_private_seed(path: &Path, seed_hex: &str) -> Result<()> {
    use std::io::Write;
    let mut dir = path.parent();
    while let Some(d) = dir {
        if d.join(".git").exists() {
            bail!(
                "refusing to write a private key inside a git working tree ({}); name a path outside every repository",
                d.display()
            );
        }
        dir = d.parent();
    }
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o400);
    }
    let mut file = options.open(path).with_context(|| {
        format!(
            "creating {} (it must not exist: a key is never overwritten)",
            path.display()
        )
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o400))
            .with_context(|| format!("setting mode 0400 on {}", path.display()))?;
    }
    writeln!(file, "{seed_hex}").with_context(|| format!("writing {}", path.display()))?;
    Ok(())
}

struct NamedSigner {
    actor: PolicyActor,
    signer: Signer,
}

fn paths(artefact: ArtefactArgs) -> PolicyPaths {
    let mut paths = PolicyPaths::new(artefact.repo);
    if artefact.file.as_path() != Path::new(HARNESS_POLICY_PATH) {
        paths = paths.with_policy_path(artefact.file);
    }
    paths
}

fn load_signer(args: &SignerArgs) -> Result<NamedSigner> {
    let Some(principal) = &args.principal else {
        bail!("--principal is required: `service:<principal>` or `human_<handle>`, or set {PRINCIPAL_ENV}");
    };
    let actor: PolicyActor = principal.parse().map_err(|_| {
        anyhow::anyhow!("--principal must be `service:<principal>` or `human_<handle>`, got {principal:?}")
    })?;
    let Some(file) = &args.signing_key_file else {
        bail!("--signing-key-file is required (or set {SIGNING_KEY_ENV}): a policy record is signed by a stable key, never a throwaway one");
    };
    let signer = Signer::from_seed_file(file)
        .map_err(|e| anyhow::anyhow!("--signing-key-file {}: {e}", file.display()))?;
    Ok(NamedSigner { actor, signer })
}

fn load_keys(args: &KeysArgs) -> Result<Verifier> {
    let Some(dir) = &args.keys_dir else {
        bail!("--keys-dir is required (or set {KEYS_DIR_ENV}): the directory of trusted PEM public keys");
    };
    let pubkeys = Verifier::load_pubkeys_from_dir(dir)
        .with_context(|| format!("loading pubkeys from {}", dir.display()))?;
    if pubkeys.is_empty() {
        bail!(
            "no PEM files found in {} (expected *.pem whose stem matches a signing_key_id)",
            dir.display()
        );
    }
    Ok(Verifier::new(pubkeys))
}

/// Print the receipt; a refusal is exit 2, after the receipt and the reason are on their streams.
fn finish(receipt: PolicyReceipt) -> Result<()> {
    println!("{}", serde_json::to_string_pretty(&receipt)?);
    if receipt.refused() {
        eprintln!(
            "caretakerctl policy {} REFUSED: {}",
            receipt.command, receipt.reason
        );
        std::process::exit(REFUSED_EXIT);
    }
    Ok(())
}

fn harness(cmd: HarnessPolicyCmd) -> Result<()> {
    match cmd {
        HarnessPolicyCmd::Check { artefact } => {
            let paths = paths(artefact);
            let file = paths.policy_file();
            let bytes = std::fs::read(&file).with_context(|| format!("reading {}", file.display()))?;
            let report = engine::check::check(&String::from_utf8_lossy(&bytes), &paths.policy_label());
            println!("{}", serde_json::to_string_pretty(&report)?);
            if !report.ok {
                for finding in &report.findings {
                    eprintln!("  {finding}");
                }
                bail!(
                    "{} check finding(s) in {}",
                    report.findings.len(),
                    paths.policy_label()
                );
            }
            Ok(())
        }
        HarnessPolicyCmd::Keygen {
            private_key_file,
            public_key_file,
        } => {
            let (signer, seed_hex) = Signer::generate_with_seed()?;
            write_private_seed(&private_key_file, &seed_hex)?;
            let public_path = public_key_file.unwrap_or_else(|| {
                let mut p = private_key_file.clone();
                let name = format!(
                    "{}.pub",
                    private_key_file.file_name().unwrap_or_default().to_string_lossy()
                );
                p.set_file_name(name);
                p
            });
            let pem = caretaker_evidence::verify::public_key_to_pem(&signer.public_key());
            std::fs::write(&public_path, &pem)
                .with_context(|| format!("writing {}", public_path.display()))?;
            eprintln!(
                "key id: {} (public key {})",
                signer.signing_key_id(),
                public_path.display()
            );
            print!("{}", String::from_utf8_lossy(&pem));
            Ok(())
        }
        HarnessPolicyCmd::Sign { artefact, signer } => {
            let paths = paths(artefact);
            let named = load_signer(&signer)?;
            let forge = engine::forge_for(&paths.repo);
            finish(engine::sign(&paths, &named.actor, &named.signer, forge.as_ref())?)
        }
        HarnessPolicyCmd::Apply {
            artefact,
            signer,
            keys,
        } => {
            let paths = paths(artefact);
            let named = load_signer(&signer)?;
            let trusted = load_keys(&keys)?;
            let forge = engine::forge_for(&paths.repo);
            finish(engine::apply(
                &paths,
                &named.actor,
                &named.signer,
                &trusted,
                forge.as_ref(),
            )?)
        }
        HarnessPolicyCmd::Show {
            artefact,
            receipt,
            keys,
        } => {
            let paths = paths(artefact);
            let id: PolicyReceiptId = receipt.parse().map_err(|_| {
                anyhow::anyhow!("--receipt must be a receipt id (`polrec_…`), got {receipt:?}")
            })?;
            let trusted = load_keys(&keys)?;
            let report = engine::show(&paths, &id, &trusted)?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            if !report.ok {
                for defect in &report.defects {
                    eprintln!("  {defect}");
                }
                eprintln!("caretakerctl policy show REFUSED: receipt {id} does not verify");
                std::process::exit(REFUSED_EXIT);
            }
            Ok(())
        }
        HarnessPolicyCmd::Load {
            artefact,
            digest,
            keys,
        } => {
            let paths = paths(artefact);
            let digest = well_formed_digest(&digest)
                .ok_or_else(|| anyhow::anyhow!("--digest must be `sha256:<64 hex>`, got {digest:?}"))?;
            let trusted = load_keys(&keys)?;
            match engine::load(&paths, &digest, &trusted) {
                Ok(loaded) => {
                    println!("{}", serde_json::to_string_pretty(&loaded)?);
                    Ok(())
                }
                Err(EngineError::Refused { reason, detail }) => {
                    eprintln!("caretakerctl policy load REFUSED: {reason}: {detail}");
                    std::process::exit(REFUSED_EXIT);
                }
                Err(e) => Err(e.into()),
            }
        }
    }
}

/// The embedded merge-policy bundle: what `validate` and `digest` report on.
fn embedded(cmd: super::PolicyCmd) -> Result<()> {
    use caretaker::policy::PolicyLoader;
    let loader = PolicyLoader::with_defaults();
    let bundle = loader.load_embedded().context("loading embedded policy bundle")?;
    match cmd {
        super::PolicyCmd::Validate => {
            #[derive(serde::Serialize)]
            struct PolicyValidateOutput {
                digest: String,
            }
            println!(
                "{}",
                serde_json::to_string_pretty(&PolicyValidateOutput {
                    digest: bundle.digest.to_string()
                })?
            );
        }
        super::PolicyCmd::Digest => println!("{}", bundle.digest),
        _ => unreachable!("the harness policy commands are dispatched before this"),
    }
    Ok(())
}

/// `caretakerctl policy …`: both halves of the command group.
pub fn run(cmd: super::PolicyCmd) -> Result<()> {
    match cmd {
        policy @ (super::PolicyCmd::Validate | super::PolicyCmd::Digest) => embedded(policy),
        super::PolicyCmd::Harness(harness_cmd) => harness(harness_cmd),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_artefact_at_the_default_path_keeps_the_default_paths() {
        let a = ArtefactArgs {
            repo: PathBuf::from("/r"),
            file: PathBuf::from(HARNESS_POLICY_PATH),
        };
        assert_eq!(paths(a).policy_label(), HARNESS_POLICY_PATH);
        let a = ArtefactArgs {
            repo: PathBuf::from("/r"),
            file: PathBuf::from("policy/other.toml"),
        };
        assert_eq!(paths(a).policy_file(), PathBuf::from("/r/policy/other.toml"));
    }

    #[test]
    fn a_missing_key_or_keys_dir_is_an_argument_error_before_anything_is_read() {
        let e = load_signer(&SignerArgs {
            principal: Some("service:policy-evaluator".to_owned()),
            signing_key_file: None,
        })
        .err()
        .unwrap();
        assert!(e.to_string().contains("--signing-key-file"), "{e}");
        let e = load_signer(&SignerArgs {
            principal: None,
            signing_key_file: Some(PathBuf::from("x")),
        })
        .err()
        .unwrap();
        assert!(e.to_string().contains("--principal"), "{e}");
        let e = load_keys(&KeysArgs { keys_dir: None }).err().unwrap();
        assert!(e.to_string().contains("--keys-dir"), "{e}");
        let dir = tempfile::tempdir().unwrap();
        let e = load_keys(&KeysArgs {
            keys_dir: Some(dir.path().to_path_buf()),
        })
        .err()
        .unwrap();
        assert!(e.to_string().contains("no PEM files"), "{e}");
    }
}
