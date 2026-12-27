# Runner retry policy

Generic, fail-closed controller for standard free GitHub-hosted macOS build jobs. No game files, inputs, credentials, or private repository references.

- [retry.py](retry.py): checks actual job status, annotations, runner assignment, source SHA, duplicate runs, and GitHub limits. `--apply --watch` polls every 5 minutes and retries genuine runner nonacquisition immediately when the poll confirms failure. No application-defined retry cap. Stops on success, unrecognized cancellation, code/test failure, API permission/billing/rate limit, or GitHub's own re-run limit.
- [policy.json](policy.json): public data-only policy read from main at every check. Only this centrally maintained policy needs changing for backoffs.
- [Reusable workflow](.github/workflows/retry.yml): calls the pinned reviewed script on a standard free Ubuntu runner, with caller-repository Actions write/checks read/content read access. **Public caller repositories only**; private runner budgets require a separately verified zero-cost route. Never pass secrets or build inputs to the controller.
- A project uses an explicit approved workflow name and branch filter under `workflow_run: types: [completed]` (prefer a stable build workflow name across releases). Call this workflow only for a failed original build in the same repository, with its run ID, full head SHA, exact macOS job name, and whether the current host is compatible with Intel. A manual `workflow_dispatch` on the approved controller may attach it to an already-existing run. Do not start another controller for a run already supervised; the workflow serializes on the run ID.
- The original build uses the same source, inputs, target architecture, host label, and delivery protections. The reusable workflow will not change runner labels. For Intel migration use a separately approved existing pinned workflow input with the CLI controller; otherwise stop on incompatible labels. No paid runners, new game builds, limit bypass, or policy-copy divergence.
- GitHub hosted controller jobs are limited to six hours and re-runs to the GitHub platform cap. If the controller expires, check actual state and continue only within the platform limit; never create new runs to evade limits.

Pinned reusable workflow:

```yaml
# In the project controller job:
uses: ajellia81-cmd/runner-retry-policy/.github/workflows/retry.yml@6fdf1452ec1f40661111a933de710eb030dd0d2e
with:
  run_id: "${{ inputs.run_id }}"
  source_sha: "${{ inputs.source_sha }}"
  job_name: "ios"
  intel_compatible: true
```

Local synthetic verification: `python3 retry.py --self-test`. A queued controller or passing self-test is not proof of a live re-run. Verify actual new job IDs and preserve private package delivery.
