# Taste

## Scope
- Rejects features/endpoints added beyond what was asked (e.g. a KMS key "fingerprint" endpoint); keep implementations minimal and to the requested scope. Confidence: 0.6

## Code Style
- Prefers a single self-contained Flask Python file (inline HTML/CSS/JS via `render_template_string`) rather than separate `templates/` and `static/` folders. Confidence: 0.75

## Communication
- Writes requests in Indonesian; expects Indonesian for user-facing text (UI copy, comments, flash/error messages). Confidence: 0.6
