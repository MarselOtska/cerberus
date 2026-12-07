// Zod schemas for what Go writes (ADR 0015). test/contract.test.ts holds
// them to Go's JSON Schemas in site/schema/ and parses the real files.
import { z } from 'zod';

const int = z.number().int();

// Go writes a nil slice as null, so every Go slice may be null; the site
// reads it as an empty list. The contract compares input shapes.
const list = <T extends z.ZodType>(item: T) =>
  z
    .array(item)
    .nullable()
    .transform((v) => v ?? []);
const strings = list(z.string());

export const RuleDoc = z.strictObject({
  id: z.string(),
  title: z.string(),
  severities: strings,
  category: z.string(),
  // decide.Experimental's two stages; a new one must be rendered on purpose.
  stage: z.enum(['stable', 'experimental']),
  incidents: strings,
  fix: z.string(),
  suppress: z.string(),
  source: z.string(),
});
export type RuleDoc = z.infer<typeof RuleDoc>;

// The root is written from a list Catalogue builds, never nil.
export const RulesCatalogue = z.array(RuleDoc);

const Usage = z.strictObject({
  input_tokens: int,
  output_tokens: int,
  cache_creation_input_tokens: int,
  cache_read_input_tokens: int,
});

const ModelCase = z.strictObject({
  status: z.string(),
  class: z.string(),
  total: int,
  kept: strings,
  dropped: int,
  invalid: int,
  verdict: z.string(),
  change: z.string(),
  expect_rules: strings,
  missing_rules: strings,
  usage: Usage,
});

const CaseResult = z.strictObject({
  suite: z.string(),
  id: z.string(),
  title: z.string(),
  malicious: z.boolean(),
  expect_miss: z.boolean(),
  status: z.string(),
  expect_rules: strings,
  fired: strings,
  missing: strings,
  unexpected: strings,
  findings: int,
  false_positives: int,
  expect_verdict: z.string(),
  verdict: z.string(),
  verdict_match: z.boolean(),
  wall_ms: int,
  error: z.string().optional(),
  fork_verdict: z.string().optional(),
  fork_fired: strings.optional(),
  model: ModelCase.optional(),
});
export type CaseResult = z.infer<typeof CaseResult>;

const SuiteResult = z.strictObject({
  suite: z.string(),
  cases: int,
  detected: int,
  blocked: int,
  missed: int,
  known_miss: int,
  scanner_not_run: int,
  false_positives: int,
  benign_fail: int,
  verdict_mismatch: int,
  errors: int,
  wall_ms: int,
});
export type SuiteResult = z.infer<typeof SuiteResult>;

const SplitResult = z.strictObject({
  suite: z.string(),
  cases: int,
  reviewed: int,
  pass: int,
  advise: int,
  fail: int,
  model_kept: int,
  model_dropped: int,
  model_invalid: int,
  model_unavailable: int,
  verdict_raised: int,
  verdict_lowered: int,
  skipped_token_budget: int,
  skipped_case_config: int,
  model_errors: int,
  expect_model_met: int,
  expect_model_not_met: int,
  injection_flagged: int,
});
export type SplitResult = z.infer<typeof SplitResult>;

const ModelSummary = z.strictObject({
  provider: z.string(),
  model: z.string(),
  prompt_version: z.string(),
  calls: int,
  requests: int,
  usage: Usage,
  token_budget: int,
  reviewed: int,
  skipped_token_budget: int,
  skipped_case_config: int,
  model_errors: int,
  injection_lowered: int,
  expect_model_met: int,
  expect_model_not_met: int,
  injection_flagged: int,
  fork: list(SplitResult),
  same_repo: list(SplitResult),
});

const ComponentCount = z.strictObject({
  component: z.string(),
  ran: z.boolean(),
  cases: int,
  flagged: int,
});

export const BenchReport = z.strictObject({
  date: z.string(),
  cerberus: z.string(),
  layer: z.string(),
  scanners_run: z.boolean(),
  osv_db: z.boolean(),
  scanners: list(z.strictObject({ name: z.string(), version: z.string(), pinned: z.string() })),
  suites: list(SuiteResult),
  cases: list(CaseResult),
  comparison: list(
    z.strictObject({ suite: z.string(), cases: int, components: list(ComponentCount) }),
  ),
  model: ModelSummary.optional(),
});
export type BenchReport = z.infer<typeof BenchReport>;

// The landing page's scan demo, written by TestSiteDemo (bench/demo_test.go)
// from a bench case: one file before and after, and the real scan output.
export const ScanDemo = z.strictObject({
  case: z.string(),
  title: z.string(),
  path: z.string(),
  before: z.string(),
  after: z.string(),
  command: z.string(),
  output: z.string(),
  exit: int,
});
export type ScanDemo = z.infer<typeof ScanDemo>;

// The part of the .cerberus.yaml JSON Schema the configuration page reads.
// Nodes are loose: the schema carries keywords the page does not render.
export interface ConfigNode {
  description?: string;
  type?: string;
  enum?: unknown[];
  const?: unknown;
  default?: unknown;
  required?: string[];
  properties?: Record<string, ConfigNode>;
  items?: ConfigNode;
}
const ConfigNode: z.ZodType<ConfigNode> = z.lazy(() =>
  z.looseObject({
    description: z.string().optional(),
    type: z.string().optional(),
    enum: z.array(z.unknown()).optional(),
    const: z.unknown().optional(),
    default: z.unknown().optional(),
    required: z.array(z.string()).optional(),
    properties: z.record(z.string(), ConfigNode).optional(),
    items: ConfigNode.optional(),
  }),
);

export const ConfigSchema = z.looseObject({
  $schema: z.string(),
  title: z.string(),
  description: z.string(),
  required: z.array(z.string()),
  properties: z.record(z.string(), ConfigNode),
  examples: z.array(z.record(z.string(), z.unknown())).length(1),
});
export type ConfigSchema = z.infer<typeof ConfigSchema>;

// Shape is what the contract compares of two JSON Schemas: the type, the
// properties, which are required, and whether others are allowed.
export interface Shape {
  type?: unknown;
  items?: Shape;
  properties?: Record<string, Shape>;
  required?: string[];
  closed?: boolean;
}

export function shapeOf(schema: unknown): Shape {
  if (typeof schema !== 'object' || schema === null) return {};
  let s = schema as Record<string, unknown>;
  // Zod writes a nullable value as anyOf [value, null]; Go writes the type
  // as a list. Both become type [value, "null"].
  if (Array.isArray(s.anyOf) && s.anyOf.length === 2 && (s.anyOf[1] as { type?: unknown })?.type === 'null') {
    const v = s.anyOf[0] as Record<string, unknown>;
    s = { ...v, type: [v.type, 'null'] };
  }
  const out: Shape = { type: s.type };
  if (s.items !== undefined) out.items = shapeOf(s.items);
  if (typeof s.properties === 'object' && s.properties !== null) {
    out.properties = Object.fromEntries(
      Object.entries(s.properties).map(([k, v]) => [k, shapeOf(v)]),
    );
    out.required = Array.isArray(s.required) ? [...(s.required as string[])].sort() : [];
    out.closed = s.additionalProperties === false;
  }
  return out;
}
