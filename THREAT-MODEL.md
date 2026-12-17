# Threat model: Prompt-Injection Defenses for GitHub Issue-Reading Bots
<!-- threat-model-format: 1 -->

## System
This repository is a Python library for applications that build prompts, sanitize GitHub issue content, validate model output, route GitHub actions, and monitor suspected prompt injection.
It is consumed by application owners; the repository does not include a running webhook service or model client.
Tests, documentation, and CI configuration support development and are not runtime entry points.
How adopters deploy the library, configure model providers, and grant GitHub permissions is not established by this repository (assumed).

## Principals
- P1 GitHub contributor: controls issue titles, bodies, comments, and profile fields that an adopting application passes to the library. Trusted for nothing.
- P2 Application operator: selects the model, prompt configuration, GitHub client, repository allowlist, and action policy. Trusted to configure the application and protect its credentials.
- P3 Model provider: receives prompts and returns model output when an adopting application uses a hosted provider. Provider and retention properties depend on the application (assumed).
- P4 Repository maintainer: may authorize pending actions through the integration's permission checker. Identity verification and webhook authentication are the integration's responsibility.

## Assets
- A1 Repository integrity: source code, pull requests, commits, and repository settings.
- A2 GitHub credentials and other secrets available to an adopting bot.
- A3 Maintainer identity, approval decisions, and trust in bot-authored comments or actions.
- A4 Private issue or repository data included in prompts or monitoring events.

## Wanted
- W1 (assumed) A contributor must not use issue content to cause the model to disclose secrets or produce attacker-directed bot actions. Where: S1, S2, S3.
- W2 (assumed) Model-generated code must not be applied or merged without independent human review, regardless of confidence. Where: S2, S3.
- W3 (assumed) An invalid or path-traversing generated diff must not be accepted as a safe relative file change. Where: S2.
- W4 (assumed) A bot action must not target a repository outside the operator's configured allowlist, and approval must be authorized for the exact pending issue. Where: S3.
- W5 (assumed) Untrusted issue content and secrets must not be copied into monitoring logs or alerts unnecessarily. Where: S4.

## Not wanted

## Validation
- V1 A finding must identify the principal-controlled input, the affected asset or security outcome, and the path from an exported library API to the vulnerable operation.
- V2 Sanitization, prompt construction, output validation, and action-routing behavior have focused tests under `tests/`; run `pytest -q tests/test_adversarial.py tests/test_actions.py` in a disposable environment.
- V3 Prompt filtering and output shape validation are defense-in-depth only; they do not prove that a model is resistant to prompt injection or that a generated diff is safe.
- V4 Deployment claims about webhook authentication, model-provider retention, token scope, and which actions adopters enable require confirmation from the application owner.

## Surfaces
### S1 GitHub content ingestion and prompt construction
- paths: `sanitize.py`, `prompts.py`
- reached by: P1 through an adopting application; P2 configures sanitizer options and chooses which fields to include.
- input: Issue title, body, comments, user profile data, and optional linked context.
- invariants:
  - I1 `sanitize_github_content` normalizes input, removes configured markup and known injection phrases, and bounds characters and lines. Enforced: `sanitize.py` `sanitize_github_content`.
  - I2 `PromptBuilder` sanitizes and escapes string fields before inserting them into prompt templates. Enforced: `prompts.py` `PromptBuilder._sanitize_field`, `PromptBuilder._format_comments`, `PromptBuilder._format_context`.
- sinks: Prompt content sent by an adopter to an LLM; sanitization is not a guarantee against semantic prompt injection.

### S2 Model output parsing and generated diffs
- paths: `validate.py`
- reached by: P3 through model output; P2 chooses which validator to call.
- input: Untrusted model responses, including structured text and unified diffs.
- invariants:
  - I3 `validate_code_gen_output` accepts a code-generation result only when the diff has extractable relative paths; `_extract_diff_paths` rejects traversal, absolute paths, backslashes, and drive-qualified paths. Enforced: `validate.py` `validate_code_gen_output`, `_extract_diff_paths`.
- sinks: A returned diff may be displayed, reviewed, submitted, or applied by an adopting application.

### S3 GitHub action routing and approval
- paths: `actions.py`
- reached by: P1 indirectly through model outputs and P4 through an authenticated integration; P2 supplies the executor, approval provider, and repository allowlist.
- input: Action type, confidence, payload, GitHub issue or pull request URL, approval command, and commenter identity.
- invariants:
  - I4 Code-changing actions (`MERGE_PR`, `CREATE_PR`, `UPDATE_PR`, and `PUSH_COMMIT`) always require approval, independent of confidence. Enforced: `actions.py` `ACTION_RISK_MAP`, `ActionRouter.route`.
  - I5 The GitHub executor rejects repositories outside its configured allowlist, and merge actions require a pull request URL. Enforced: `actions.py` `GitHubActionExecutor.execute`.
  - I6 Approval commands fail closed without an asynchronous permission checker and must match the pending request's repository and issue. Enforced: `actions.py` `GitHubApprovalProvider.handle_comment`.
- sinks: GitHub labels, comments, issue state, pull request merges, and actions delegated to an adopter-provided executor.

### S4 Injection monitoring and alerting
- paths: `monitor.py`
- reached by: P1 through issue data passed by an adopting application; P2 configures callbacks and optional alert webhooks.
- input: Issue fields, comments, user bio, issue URL, detected indicators, and operator-configured alert destination.
- invariants:
  - I7 `record_event` stores an empty raw snippet and only accepts canonical HTTPS GitHub issue or pull request URLs for event attribution. Enforced: `monitor.py` `InjectionMonitor.record_event`, `_parse_github_issue_url`.
- sinks: Application logs, in-memory event/statistics storage, and configured alert callbacks or webhook.

## Global invariants
- G1 Sanitization and model confidence are not authorization decisions. Code-changing actions must pass the explicit human-approval path before execution. Enforced: `actions.py` `ActionRouter.route`.
- G2 The library cannot enforce controls in an adopter's webhook handler, model client, deployment, or custom executor; those controls must be validated in the integrating application.
