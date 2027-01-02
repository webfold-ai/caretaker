# Caretaker publication approval for Git

**Review candidate, 2 January 2027.** The verifier is local. No issuer, DID document, signing identity, GitHub App installation or repository rule has been enrolled by this change. Until those are provisioned, managed publication fails closed.

## Reuse the deployed identity model

[AIM](https://github.com/webfold-ai/aim/blob/main/crates/aim-core/src/claims.rs) remains the agent issuer. Its broker supports RFC 8693 actor chains. Use the existing human OIDC session and its tenant boundary for the reviewer. [AIM browser verification](https://github.com/webfold-ai/aim/pull/50) authenticates a browser ID token without issuing authorisation scopes. [Webfold SaaS](https://github.com/webfold-ai/webfold-saas-api/blob/main/src/auth.rs) already separates Hydra credentials from Kleis API keys. [Tasmanian Cloud auth-deploy](https://github.com/Tasmanian-Cloud/auth-deploy) describes its own Kratos and Hydra deployment. Keep their trust domains separate.

[Nexus #30](https://github.com/webfold-ai/nexus/pull/30) merged support for external identity verification. Its [links authenticator](https://github.com/webfold-ai/nexus/blob/main/src/identity/auth.rs) checks the configured issuer, uses live links and memberships, and caps delegated identities at Viewer. Configuration is opt-in. The [managed cutover review](https://github.com/webfold-ai/nexus/blob/main/src/identity/managed_cutover.rs) on main checks admission freshness and binding parity. It is read-only and explicitly grants no resource permission. The [Telos AIM integration notes](https://github.com/webfold-ai/telos/blob/main/docs/research/novu-takein-742-slice2.md) name AIM as the agent identity source. Telos already records a human decision and enforces host policy. No new identity provider, accounts, memberships or token exchange are needed.

### Trusted handoff

1. The existing Nexus verifier checks ES256, pinned issuer and audience, lifetime and replay. Resolve the current IdentityLink using the exact issuer, upstream namespace and opaque subject. Use the active WorkspaceLink, current Nexus principal and membership, and the existing tenant admission and repository resource policy. Re-check revocation at redemption. Refuse unknown links, stale admission and unavailable policy. An AIM token alone does not grant Git write access.
2. Populate AimBinding only from that trusted context. Use aim_identity over the three opaque components, the configured audience after verification, link IDs, Nexus principal and workspace, delegation flag and token expiry. Never forward a bearer to Fleetsec. Place the same binding in the protected Grant and Scope. It is committed in the Git subject and the ML-DSA decision. Bound the grant and decision by the token expiry. The verifier rejects delegated agent writes. A new binding requires a new review.
3. For runner requests include runner_binding over the Kleis resolver's principal and exact git lease. The controller must establish the association between this runner and the linked AIM principal. The daemon validates the existing Kleis lease for tenant, repository and work order and supplies the recomputed digest before forwarding and on readback. A runner-bound grant is refused by direct publication paths. Keep the runner and underlying approver separate.
4. Require independent human approval through the existing authenticated operator context. The organisation DID identifies the evidence issuer. It does not introduce a second human sign-in or require all operators to enrol personal DIDs. Existing hardware signing, DCO and code-owner review remain independent.

Nexus supplies the service-only `identity::publication::redeem` operation. An AIM subject does not carry an organisation claim. An organisation link is a Nexus administrative assertion (`verified = 0`) that must match the independently admitted customer, current membership and exact workspace. A trusted controller must still supply current ACLs, obtain the independent Telos record and deliver the result to Caretaker over an authenticated service channel. The local verifier cannot establish live link freshness by itself.

## Separate decisions

| Decision | Authority | Evidence |
|---|---|---|
| Who may request and approve | Nexus tenant and workspace membership, policy, current DID binding and role | Stable principal IDs, work order, scoped grant, generation, one-time challenge |
| What the human approved | Trusted Telos operator channel or answer source | Sealed one-call approval for the exact subject and challenge, with a current independent reviewer |
| Who issued permission to publish | Caretaker with a dedicated ML-DSA-87 key | SignedEvidence PublicationV1, issuer DID, assertion method, exact scope and expiry |
| Who signed the Git object | Enrolled individual or permitted service account | Git SSH or OpenPGP signature, exact key fingerprint and author and committer checks |
| Who certifies contribution rights | Human contributor | Their personal DCO declaration. A matching trailer is a syntax check only |
| What the forge received | GitHub and the protected repository | Per-object verification, exact ref readback, required checks and code-owner review |

The [DID Core assertion relationship](https://www.w3.org/TR/did-core/#assertion) authorises the issuer's method to make a claim. The human uses the existing authenticated operator channel. This is an application profile over an offline, pinned projection of a DID document. It neither resolves arbitrary identifiers nor implements a W3C Verifiable Credential cryptosuite. The [ML-DSA](https://csrc.nist.gov/pubs/fips/204/final) proof protects the Caretaker decision. The existing Git and Nexus authentication layers remain classical. [GitHub signature verification](https://docs.github.com/en/authentication/managing-commit-signature-verification/about-commit-signature-verification) is checked separately.

## Source boundaries

- [Caretaker policy signing](https://github.com/webfold-ai/caretaker/pull/129) and [Transit](https://github.com/webfold-ai/caretaker/pull/133) supply the evidence envelope and RecordSigner. Use a separate Transit key, dedicated ACL and authenticated caller for publication. Never allow the general event sink, a runner or arbitrary message-signing clients to use that key. Continue verifying the existing reviewed policy chain.
- [Nexus archive proof](https://github.com/webfold-ai/nexus/blob/main/src/identity/archive_proof.rs) authenticates an archive transfer. Do not repurpose its nonce or operation. [Managed evidence](https://github.com/webfold-ai/nexus/blob/main/src/domain/managed_evidence.rs) is readback only. Use a publication-specific approval bound to the existing session and a durable transaction.
- [Telos human approvals](https://github.com/webfold-ai/telos/pull/59) record principal kind and channel. The hash is reproducible by anyone. Only accept a receipt retrieved from the trusted log and bound to an authenticated reviewer. Keep the [pinned policy reader](https://github.com/webfold-ai/telos/pull/41).
- The GitHub installation token authorises API requests. Existing App authentication and webhook validation do not establish a Git signer. Give the broker the least repository access needed for the proposed operation. Keep rules administration, bypass and approval out of the broker.

## Publication protocol

1. Resolve the installation, immutable repository ID and canonical owner/name against a reviewed policy. Check current protections and default branch. Bind task, workspace, tenant, approved base, current remote tip, ref, Git identity, hardware enrolment, attribution policy and expiry. Install an exact grant only for a permitted proposal branch. Refuse a renamed or transferred repository until reviewed again. For all organisations, managed hosts must have the guard installed centrally. Owner detection in client tools is defence in depth.
2. Run `fleet-commit-guard subject prepare` from the proposal branch. Prepare authorises only local creation and inspection during its short lifetime. The agent never borrows an individual's signing key. Finalise formatting before signing. Preserve the branch on failure.
3. For the frozen signed proposal, run `fleet-commit-guard subject publish`. Review the complete change and its destination. For an annotated release tag use `subject release` with a separate hardware-backed human grant. The verifier hashes the typed grant, operation and head, then the sorted raw Git objects introduced against the independently trusted base, including object type, length and content. This binds the delta to the enrolled baseline. Establish a strong independently verified baseline when onboarding an existing repository. Gitlinks identify separate repositories and require their own evidence.
4. The Nexus adapter must re-read membership, binding generation, policy revision and exact grant at redemption. Bind its fresh random 32-byte nonce to the subject, audience, reviewer, principal and workspace. Bind the existing verified session to the exact publication approval. Read the operator record for call ID `git-publication-v1-<subject>-<challenge>` and rule `caretaker.git-publication.v1`. Call Telos `ApprovalReceipt::publication_hash` and compare with the decision. Reject scripted, agent, standing, stale, self-approved or replayed decisions. Atomically consume the challenge. Implement this as `PublicationApprovals::redeem` before enabling the issuer. There is no permissive production implementation.
5. Caretaker `sign_publication` uses RecordSigner after redemption. Sign the exact PublicationV1 commitment and immediately verify against the pinned key. The wire input is compact serde JSON of the v1 domain and typed Decision in declaration order. Preserve field order for independent implementations. Expiry is at most 120 seconds. A signing failure burns the challenge. Persist the decision, signed proof and trust revision with the work order.
6. Fleetsec verifies Git objects, the scoped Caretaker proof and the kill switch before a credentialed write. The broker consumes the publication nonce by durable exclusive creation. Multiple hosts require a single atomic namespace or a transactional shared equivalent. Local hooks provide feedback only. Route all credentials through the broker. Never grant direct push credentials to the agent.
7. Read back each GitHub commit and the exact ref before reporting success. A failure after sending means publication may have occurred. Reconcile read-only. Do not force, roll back, automatically retry, retag or open a PR on an uncertain result. Persist local and forge outcomes separately. A draft PR never grants merge authority.

## Host provisioning contract

Keep the following under a service-controlled `/etc/fleetsec`. Reject untrusted checkout mounts for these paths. All inputs except the spent directory must be immutable to the verifier and to the workspace. Only a trusted controller may replace the active snapshot. Use the Rust structs for the precise JSON types.

| Path | Contents |
|---|---|
| commits.json | Array of Grant from caretaker-fleetsec/src/bin/fleet-commit-guard.rs. Exactly one match per scope and destination |
| authority.json | Array of Anchor with Authority from caretaker-evidence/src/publication.rs and the associated public verification bytes. One active anchor per tenant, work order, repo and revision. Resolve the DID out of band and pin the key ID, controller, method, assertion relationship, generation and validity |
| decisions/subject.json | Substitute the 64-character lowercase subject digest for subject. The file contains decision and proof, with no private material |
| spent/ | Broker-only durable one-time markers. The existing CLI requires a writable submount here. A missing or unavailable store denies the attempt |
| mirrors/tenant/owner/repo/objects | Trusted Git object baseline for runner quarantine |
| allowed_signers, revoked, openpgp/ | Controlled verification and revocation material. Prove physical key custody at enrolment. A fingerprint or boolean alone cannot do that |
| github/ | Service-only GitHub readback configuration. Keep installation token issuance outside checkout code |

## Rollout and limits

Treat twn-Lloyd and yokoszn as potential reviewers where current policy grants that role. Resolve logins to stable principal IDs before enrolment. No role is granted by this document. [Apeiron](https://github.com/webfold-ai/apeiron/blob/main/CONTRIBUTING.md) retains its owner, hardware-key, human DCO and Assisted-by requirements. Agents prepare changes only. Do not modify [PR 166](https://github.com/webfold-ai/apeiron/pull/166) or old tags. A new human submission may supersede old work after independent review.

Before enforcing across Webfold AI and Tasmanian Cloud, inventory every installation and repository, including private repositories. Verify protections through an authorised administrative read. Start with a disposable protected repository, exercise key rotation and revocation, prove that stolen or stale approval data never authorises another ref, verify remote acceptance and rejection, and inspect the stored receipt. Preserve all existing required checks, branch protections and bypass limits. Keep human publishing available during rollout. Missing authority should suspend agent publication.

Current coverage is GitHub SHA-1 repositories, a single enrolled Git signer per range, new runner proposal refs, and bounded packs. Local hooks do not provide distributed replay protection. The current client-side remote-state read and normal Git push are separate operations. Require the trusted mediated path for strict ref-state enforcement. Hardware custody, live Nexus redemption, broker-only credentials, durable receipt ingestion, App installation, DID resolution, release-tag readback and GitHub rules remain operational acceptance gates. A new organisation or forge requires explicit onboarding.

## Regression commands

Run `bash verification/git-publication/regression.sh` from Caretaker. Set `NEXUS_ROOT` and `TELOS_ROOT` to the corresponding review checkouts if they are outside the parent directory. Set `IOTADB_ROOT` to the pinned clean iotaDB checkout. Fetch its locked dependencies before the offline build. This runs the native suites and real local storage authentication tests. The App uses a loopback fixture with a disposable key. The cross-repository test uses the Nexus wire records and a sealed Telos receipt. Neither test authenticates to a live issuer or GitHub installation.

## Integration review

Use the service-only Nexus publication redemption after current repository ACL evaluation and independent tenant admission. The direct lane binds the current operator session, workspace and active links to a short-lived work order and consumes the challenge. Runner leases and releases require their separate policies. The operator record must be retrieved from the trusted Telos log by the same authenticated reviewer. Send both records only over trusted service channels.

The issuer joins the two records with the independent authority in `publication::issuer::decision`. Recheck revocation and use the existing evidence signer on the returned decision’s event. The GitHub App review method requires a trusted host callback to reconstruct the checked range, including current approval and object checks. Reusing an agent-supplied record as that callback would defeat this boundary. Deployment, enrolment, and live signing remain separate operations.

For local storage tests, point `IOTADB_ROOT` to the pinned checkout and run `bash verification/git-publication/build-iotadb.sh` with the locked dependencies cached. The script limits Cargo to one job and uses 512 code generation units for iotaDB and 256 for its server. Set `IOTADB_SERVER_BIN` and `IOTADB_MINT_KEY_BIN` to the two resulting binaries. The ignored integration tests create disposable Kleis credentials and an ephemeral server.

```sh
cargo test --locked -j 1 -p caretaker-fleetsec --test auth -- --ignored --test-threads=1
cargo test --locked -j 1 -p caretaker-runner --test iotadb_auth -- --ignored --test-threads=1
```

## Verify the installed App before a review

Run this on the credential host using the App already configured for Caretaker. Resolve the six arguments from the operator-approved installation inventory and the accepted repository work order. Do not pass key material, an installation token, a worker-supplied URL or a token slot.

```sh
caretakerctl token verify-review \
  --app-id "$PINNED_APP_ID" --installation-id "$PINNED_INSTALLATION_ID" \
  --repository-id "$REPOSITORY_ID" --repository "$OWNER_REPO" \
  --base "$BASE_BRANCH" --base-sha "$BASE_OID"
```

This command uses the same repository and protected-branch check as draft publication. It requests a short-lived installation token for just that repository with read access to contents and write access to pull requests. It emits only a timestamp and the checked public pins on success. It never writes a ref, PR, grant or credential slot. Reject an absent or false protection flag. A successful check can become stale, so the controller repeats it at publication.

The controller calls `publication::issuer::attest` with the consumed Nexus redemption, authenticated Telos review, dedicated evidence signer and an independent current policy lookup. The lookup must recheck revocation, grant generation and the DID assertion method on every invocation. The controller discards the result if verification fails after signing. The attestation cannot make an unsigned Git object verified or certify a contributor.
