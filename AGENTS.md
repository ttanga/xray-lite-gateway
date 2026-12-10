# Development guidelines

## Project scope and engineering philosophy

Xray Lite Gateway is a small, single-user home application, not an enterprise product. Optimize for fast delivery, reliable everyday operation, simplicity, and ease of maintenance. Apply these guidelines to every task, regardless of which agent or chat initiated it.

- Prefer the simplest correct solution that meets the actual requirements. Reuse existing code and standard libraries. Avoid speculative features, unnecessary abstractions, frameworks, managers, and large refactors.
- Keep implementation and investigation proportional to the task and its real risks. Do not exhaustively analyze hypothetical edge cases or enterprise-scale scenarios that are irrelevant to this deployment.
- Make focused changes. Do not expand a small fix into a broad architecture review, unrelated cleanup, or additional development iteration without a concrete reason.
- Favor readable, straightforward code over architectural sophistication. Do not optimize for hypothetical scale, multi-tenancy, high availability, or future extensibility unless explicitly requested.

## Testing and verification

- Use targeted, proportionate verification. Small changes normally need only relevant checks; do not add tests for every line, trivial getter, cosmetic change, or hypothetical edge case.
- Add focused regression tests for meaningful bugs and critical behavior when they provide clear value. Reuse existing tests and avoid elaborate mocks, fixtures, or test infrastructure.
- Run broader checks when changes affect shared behavior, security, networking, process lifecycle, or release integrity, or when explicitly requested. Do not repeatedly run expensive stress tests without a concrete reason.
- Do not weaken root/API security, Kill Switch, process ownership, data preservation, or signing integrity in the name of simplicity. Preserve existing safety guarantees and tests.
- Distinguish actual verification from assumptions. Report failed or skipped checks and material limitations. Never claim hardware tests passed if they were not run.
- Do not deploy to a real device, run hardware-in-the-loop tests, or mutate live network settings without explicit authorization.

## Completion

Deliver the requested working change with concise documentation where useful. Stop when the agreed requirements are met and proportionate checks pass. Report remaining material risks without inventing additional work. If a more complex solution is genuinely necessary, explain the concrete reason rather than introducing complexity by default.
