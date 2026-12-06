// The paste checklist on the landing page: what a repository adds to adopt
// Cerberus. The caller follows .github/workflows/cerberus.yml, the template
// getting started describes, cut to pull_request events.
export interface Step {
  title: string;
  body: string;
  file?: string;
  code: string;
}

export const checklist: Step[] = [
  {
    title: 'Add the caller workflow',
    body: 'Replace both CERBERUS_SHA with the same full commit SHA of MarselOtska/cerberus. The pull request under review cannot choose the tool that reviews it.',
    file: '.github/workflows/cerberus.yml',
    code: `name: cerberus
on:
  pull_request:
permissions:
  contents: read
# One run per pull request posts at a time, so two pushes never race on the
# sticky comment (the group in Cerberus' own cerberus.yml, for pull_request).
concurrency:
  group: cerberus-\${{ github.event.pull_request.number }}
  cancel-in-progress: true
jobs:
  review:
    permissions:
      contents: read
      pull-requests: write
      checks: write
    uses: MarselOtska/cerberus/.github/workflows/review.yml@CERBERUS_SHA
    with:
      cerberus-ref: CERBERUS_SHA
    secrets:
      anthropic-api-key: \${{ secrets.ANTHROPIC_API_KEY }}
`,
  },
  {
    title: 'Configure it on the base branch',
    body: 'Optional. Cerberus reads this file from the base branch only, so a pull request cannot loosen its own review. Without it the check fails on High findings.',
    file: '.cerberus.yaml',
    code: `# yaml-language-server: $schema=https://raw.githubusercontent.com/MarselOtska/cerberus/main/site/public/schema/cerberus.json
version: 1
fail_on: high
`,
  },
  {
    title: 'Require the workflow',
    body: 'In a repository or organization ruleset, turn on "Require workflows to pass before merging" and pick this file, so the workflow that runs comes from the ruleset and not from the pull request.',
    code: '.github/workflows/cerberus.yml',
  },
  {
    title: 'Add the model key',
    body: 'Optional. Only the Reason job reads it. Without it the review is the deterministic rules and scanners alone.',
    code: 'gh secret set ANTHROPIC_API_KEY',
  },
];
