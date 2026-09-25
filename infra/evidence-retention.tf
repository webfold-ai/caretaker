# S3 evidence retention policy — caretaker compliance audit log
#
# This document is the §11.3 deliverable of docs/COMPLIANCE.md.
# It defines the bucket layout, lifecycle, replication, and access
# controls for the evidence JSONL stream.

# ---------------------------------------------------------------------------
# Bucket layout
# ---------------------------------------------------------------------------
#
# Bucket: s3://caretaker-evidence-<region>/
#   <year>/<month>/<day>/<commit-sha>/<event-class>.jsonl
#
# Each gate run produces a key per event class:
#   s3://caretaker-evidence-us-west-2/2026/01/15/afe9804f/cargo-test.jsonl
#   s3://caretaker-evidence-us-west-2/2026/01/15/afe9804f/cargo-clippy.jsonl
#   s3://caretaker-evidence-us-west-2/2026/01/15/afe9804f/cargo-audit.jsonl
#
# The <commit-sha> component lets an auditor pin "what version of
# the code produced this evidence?" — critical for SOC 2 Type 2
# evidence collection over a rolling 12-month window.
#
# ---------------------------------------------------------------------------
# Retention policy
# ---------------------------------------------------------------------------
#
# Hot (0-30 days):    S3 Standard
# Warm (30-365 days): S3 Standard-IA
# Cold (1-7 years):   S3 Glacier Deep Archive
# After 7 years:      delete (object lock prevents early deletion
#                      by anyone — see below)
#
# Lifecycle policy (Terraform):
#
#   resource "aws_s3_bucket_lifecycle_configuration" "caretaker_evidence" {
#     bucket = aws_s3_bucket.caretaker_evidence.id
#     rule {
#       id     = "evidence-tiering"
#       status = "Enabled"
#       filter {}
#       transition {
#         days          = 30
#         storage_class = "STANDARD_IA"
#       }
#       transition {
#         days          = 365
#         storage_class = "DEEP_ARCHIVE"
#       }
#       expiration {
#         days = 2555  # 7 years
#       }
#     }
#   }
#
# ---------------------------------------------------------------------------
# Object lock (PCI-DSS Req 10.5.5 / ISO 27001 A.5.34)
# ---------------------------------------------------------------------------
#
# The bucket is created with `object_lock_enabled = true` and a
# Compliance-mode retention of 2555 days (7 years). Compliance-mode
# object lock is enforced by AWS itself — even the root account
# cannot delete a protected object before its retention period
# expires. This is the strongest defence against tampering.
#
# ---------------------------------------------------------------------------
# Replication
# ---------------------------------------------------------------------------
#
# Cross-region replication to s3://caretaker-evidence-<region-2>/ for
# availability. The destination bucket has its own Compliance-mode
# object lock with the same retention. Replication is enabled via:
#
#   resource "aws_s3_bucket_replication_configuration" "caretaker_evidence" {
#     bucket = aws_s3_bucket.caretaker_evidence.id
#     role   = aws_iam_role.caretaker_evidence_replication.arn
#     rule {
#       id     = "primary-to-secondary"
#       status = "Enabled"
#       destination {
#         bucket = aws_s3_bucket.caretaker_evidence_secondary.arn
#         storage_class = "STANDARD_IA"
#       }
#     }
#   }
#
# ---------------------------------------------------------------------------
# Access control
# ---------------------------------------------------------------------------
#
# Bucket policy: deny all by default; explicit grants to:
#   1. `caretaker-evidence-writer` role — `s3:PutObject` on
#      `arn:aws:s3:::<bucket>/<year>/<month>/<day>/<commit>/*`
#      so the daemon (or `collect_evidence.sh`) can write under the
#      date/commit hierarchy.
#   2. `caretaker-evidence-reader` role — `s3:GetObject` on the
#      whole bucket; gated by `aws:RequestTag/auditor=true` so
#      only calls from the auditor's tooling get access. The role
#      is granted to a specific IAM user (`auditor-yokoszn`).
#   3. Lifecycle-management role for the bucket — `s3:PutLifecycleConfiguration`
#      only.
#
# Block public access: ON. No anonymous reads.
#
# ---------------------------------------------------------------------------
# Audit-trail integrity (Phase 3)
# ---------------------------------------------------------------------------
#
# Each event carries an ED25519 signature over its canonical JSON.
# S3 object lock protects against tampering at the storage layer;
# the ED25519 signature protects against tampering at the *content*
# layer (e.g., a compromised AWS account replaying an old object).
#
# Verification command (Phase 3 — not yet wired):
#
#   $ orca-evidence verify --bucket caretaker-evidence-us-west-2 \
#       --since 2025-01-01 --key-id ed25519:01ABC \
#       --fail-on-mismatch
#
# ---------------------------------------------------------------------------
# Cost estimate (auditor-readable)
# ---------------------------------------------------------------------------
#
# At 100 events/second for 24 hours = 8.64M events/day.
# Average event size: 200 bytes (signed JSONL).
# Daily ingress: 1.7 GiB.
# Annual ingress: 621 GiB.
#
# S3 Standard: $0.023/GB-month * 621 GiB / 30 days = ~$15/month
# S3 Standard-IA (after 30 days): $0.0125/GB-month
# S3 Glacier Deep Archive (after 365 days): $0.00099/GB-month
#
# Total storage cost over 7 years: ~$200/year (mostly IA tier
# during the audit window).
