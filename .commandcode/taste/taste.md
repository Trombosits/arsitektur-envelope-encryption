# Taste

## Scope
- Rejects features/endpoints added beyond what was asked (e.g. a KMS key "fingerprint" endpoint); keep implementations minimal and to the requested scope. Confidence: 0.6
- When a written spec exists (research proposal, design doc), expects the implementation to follow it literally and will have off-spec additions reverted ("ikuti seperti yang ada di proposal saja"). Confidence: 0.8

## Code Style
- Prefers a single self-contained Flask Python file (inline HTML/CSS/JS via `render_template_string`) rather than separate `templates/` and `static/` folders. Confidence: 0.75

## Testing
- Prefers benchmarks/tests to exercise the real application end-to-end (HTTP into the actual app modules) instead of synthetic replicas of its logic. Confidence: 0.6

## Communication
- Writes requests in Indonesian; expects Indonesian for user-facing text (UI copy, comments, flash/error messages). Confidence: 0.6
