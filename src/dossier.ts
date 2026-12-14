import { createHash } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { join, resolve, sep } from "node:path";
import { Context, Effect, Layer } from "effect";
import { BrokerConfig, type BrokerConfigData } from "./config.js";
import { NotFoundError, SecurityViolationError, type StorageError } from "./errors.js";
import { BrokerLedger, type BrokerLedgerService } from "./ledger.js";
import { redactDeep, redactSecrets } from "./redaction.js";
import type { GetDossierInput } from "./schema.js";

export interface DossierSeriesSample {
  readonly source_pdf_page?: number;
  readonly drawing_id?: number | string;
  readonly geometry_kind?: string;
  readonly quantization_step_pt?: number;
  readonly missing_indices_count?: number;
  readonly sheet: string;
  readonly column: string;
  readonly orientation: string;
  readonly generator: string;
  readonly seed: number | null;
  readonly offset: number | null;
  readonly transform: string;
  readonly n_points: number | null;
  readonly pearson_r: number | null;
  readonly log10_p_adj: number | null;
  readonly max_abs_err: number | null;
  readonly exact_formula: string | null;
  readonly sample_values: ReadonlyArray<number>;
}

export interface ForensicCaseDossier {
  readonly metadata: {
    readonly slug: string;
    readonly doi: string | null;
    readonly pmcid: string | null;
    readonly title: string | null;
    readonly journal: string | null;
    readonly published_date: string | null;
    readonly source_axis: string | null;
    readonly source_data_url: string | null;
    readonly audit_verdict: string | null;
    readonly triage_verdict: string | null;
    readonly recipe_path: string | null;
  };
  readonly matched_series_sample: ReadonlyArray<DossierSeriesSample>;
  readonly residual_stats: {
    readonly n_matching_series: number;
    readonly best_pearson_r: number | null;
    readonly min_log10_p_adj: number | null;
    readonly min_max_abs_err: number | null;
    readonly best_exact_match_ratio: number | null;
    readonly max_clipped_dropped: number;
    readonly transforms_triggered: ReadonlyArray<string>;
    readonly seeds_verified: ReadonlyArray<number>;
  };
  readonly methods_excerpt: string;
  readonly crossref_status: {
    readonly checked: boolean;
    readonly citation_count: number | null;
    readonly retraction_or_correction_notice: boolean;
    readonly retraction_notices: ReadonlyArray<string>;
    readonly journal: string | null;
    readonly published_date: string | null;
  };
  readonly disclosure_flags: {
    readonly blacklight_overlap: boolean;
    readonly hard_disclosure_count: number;
    readonly context_disclosure_count: number;
    readonly disclosure_audit: string | null;
    readonly hard_matches: ReadonlyArray<unknown>;
    readonly context_matches: ReadonlyArray<unknown>;
  };
}

export interface DossierReaderService {
  readonly getDossier: (
    input: GetDossierInput,
  ) => Effect.Effect<
    ForensicCaseDossier,
    NotFoundError | SecurityViolationError | StorageError
  >;
}

export class DossierReader extends Context.Tag("colab-research-broker/DossierReader")<
  DossierReader,
  DossierReaderService
>() {}

const TRAVERSAL_RE = /(\.\.|\\|\0|~|^\/|^[a-zA-Z]+:\/\/)/;

export function assertSafeIdentifier(raw: string): Effect.Effect<string, SecurityViolationError> {
  const trimmed = raw.trim();
  if (!trimmed || TRAVERSAL_RE.test(trimmed)) {
    return Effect.fail(
      new SecurityViolationError({
        message: "Rejected identifier containing forbidden path traversal or URI scheme characters.",
      }),
    );
  }
  return Effect.succeed(trimmed);
}

function assertPathWithinRoot(rootDir: string, candidatePath: string): string | null {
  const resolvedRoot = resolve(rootDir);
  const resolvedTarget = resolve(candidatePath);
  if (resolvedTarget === resolvedRoot || resolvedTarget.startsWith(resolvedRoot + sep)) {
    return resolvedTarget;
  }
  return null;
}

function safeReadJson(rootDir: string, candidatePath: string): unknown | null {
  const safePath = assertPathWithinRoot(rootDir, candidatePath);
  if (!safePath || !existsSync(safePath)) {
    return null;
  }
  try {
    return JSON.parse(readFileSync(safePath, "utf8")) as unknown;
  } catch {
    return null;
  }
}

function safeReadText(rootDir: string, candidatePath: string): string | null {
  const safePath = assertPathWithinRoot(rootDir, candidatePath);
  if (!safePath || !existsSync(safePath)) {
    return null;
  }
  try {
    return readFileSync(safePath, "utf8");
  } catch {
    return null;
  }
}

function normalizeLookupKey(raw: string): string {
  return raw
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\/(?:dx\.)?doi\.org\//i, "")
    .replace(/^doi:/i, "");
}

function slugify(text: string): string {
  return text
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "_")
    .replace(/^_+|_+$/g, "");
}

function cacheKeyHash(key: string): string {
  return createHash("sha256").update(key, "utf8").digest("hex").slice(0, 24);
}

function stripXmlTags(xml: string): string {
  return xml
    .replace(/<[^>]+>/g, " ")
    .replace(/&amp;/g, "&")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/\s+/g, " ")
    .trim();
}

function extractMethodsExcerptFromCache(resultsDir: string, pmcid: string | null): string | null {
  if (!pmcid || !/^PMC\d+$/i.test(pmcid)) {
    return null;
  }
  const normalized = pmcid.toUpperCase();
  const cacheDir = join(resultsDir, "triage_cache");
  const epmcUrl = `https://www.ebi.ac.uk/europepmc/webservices/rest/${normalized}/fullTextXML`;
  const hash = cacheKeyHash(`${epmcUrl}|application/xml`);
  const xml = safeReadText(resultsDir, join(cacheDir, `${hash}.xml`));
  if (!xml) {
    return null;
  }

  // Extract <sec ...> blocks that contain Methods / Materials / Statistics titles
  const methodsMatches: string[] = [];
  const secRe = /<sec\b([^>]*)>([\s\S]*?)<\/sec>/gi;
  let match: RegExpExecArray | null;
  while ((match = secRe.exec(xml)) !== null) {
    const attrs = (match[1] ?? "").toLowerCase();
    const inner = match[2] ?? "";
    const titleMatch = inner.match(/<title[^>]*>([\s\S]*?)<\/title>/i);
    const titleText = titleMatch?.[1] ? stripXmlTags(titleMatch[1]).toLowerCase() : "";
    if (
      /method|material|experimental|statistical|reproducibility/.test(attrs) ||
      /method|material|experimental|statistical|reproducibility/.test(titleText)
    ) {
      const cleaned = stripXmlTags(inner);
      if (cleaned.length > 80) {
        methodsMatches.push(cleaned);
      }
      if (methodsMatches.join(" ").length >= 1600) {
        break;
      }
    }
  }

  if (methodsMatches.length > 0) {
    const joined = methodsMatches.join(" | ");
    return joined.length > 1500 ? `${joined.slice(0, 1497)}...` : joined;
  }

  const absMatch = xml.match(/<abstract\b[^>]*>([\s\S]*?)<\/abstract>/i);
  if (absMatch?.[1]) {
    const cleaned = stripXmlTags(absMatch[1]);
    return cleaned.length > 1200 ? `${cleaned.slice(0, 1197)}...` : cleaned;
  }
  return null;
}

interface CrossrefCacheStatus {
  readonly citation_count: number | null;
  readonly journal: string | null;
  readonly published_date: string | null;
  readonly retraction_notices: ReadonlyArray<string>;
}

function readCrossrefFromCache(resultsDir: string, doi: string | null): CrossrefCacheStatus | null {
  if (!doi) return null;
  const cacheDir = join(resultsDir, "triage_cache");
  const url = `https://api.crossref.org/works/${encodeURIComponent(doi)}`;
  const hash = cacheKeyHash(`${url}|application/json`);
  const payload = safeReadJson(resultsDir, join(cacheDir, `${hash}.json`)) as {
    message?: Record<string, unknown>;
  } | null;
  const msg = payload?.message;
  if (!msg || typeof msg !== "object") {
    return null;
  }

  const citationRaw = msg["is-referenced-by-count"];
  const citationCount =
    typeof citationRaw === "number" && Number.isFinite(citationRaw) ? citationRaw : null;

  const journals = Array.isArray(msg["container-title"]) ? msg["container-title"] : [];
  const journal = typeof journals[0] === "string" ? journals[0] : null;

  let publishedDate: string | null = null;
  for (const key of ["published-print", "published-online", "published", "issued", "created"]) {
    const field = msg[key] as { "date-parts"?: unknown } | undefined;
    const parts = Array.isArray(field?.["date-parts"]) ? field["date-parts"][0] : null;
    if (Array.isArray(parts) && parts.length > 0) {
      publishedDate = parts.map((p) => String(p).padStart(2, "0")).join("-");
      break;
    }
  }

  const notices: string[] = [];
  if (Array.isArray(msg["update-to"])) {
    for (const u of msg["update-to"] as Array<Record<string, unknown>>) {
      notices.push(`update-to:${String(u.label ?? u.type ?? "update")}`);
    }
  }
  if (Array.isArray(msg["updated-by"])) {
    for (const u of msg["updated-by"] as Array<Record<string, unknown>>) {
      notices.push(`updated-by:${String(u.label ?? u.type ?? "updated-by")}`);
    }
  }

  return {
    citation_count: citationCount,
    journal,
    published_date: publishedDate,
    retraction_notices: notices,
  };
}

interface RawHitRow {
  readonly source_pdf_page?: number;
  readonly drawing_id?: number | string;
  readonly geometry_kind?: string;
  readonly quantization_step_pt?: number;
  readonly missing_indices?: ReadonlyArray<number>;
  readonly campaign_source?: string;
  readonly source_url?: string;
  readonly engine?: string;
  readonly slug?: string;
  readonly doi?: string | null;
  readonly pmcid?: string | null;
  readonly title?: string | null;
  readonly source_axis?: string | null;
  readonly source_data_url?: string | null;
  readonly sheet?: string | null;
  readonly column?: string | null;
  readonly orientation?: string | null;
  readonly generator?: string | null;
  readonly seed?: number | null;
  readonly offset?: number | null;
  readonly transform?: string | null;
  readonly n_points?: number | null;
  readonly pearson_r?: number | null;
  readonly log10_p_adj?: number | null;
  readonly max_abs_err?: number | null;
  readonly exact_match_ratio?: number | null;
  readonly clipped_dropped?: number | null;
  readonly reproducible_snippet?: string | null;
  readonly sample_values?: ReadonlyArray<number> | null;
}

interface TriageCandidateRow {
  readonly slug: string;
  readonly group_key?: string;
  readonly verdict?: string;
  readonly source_axis?: string | null;
  readonly doi?: string | null;
  readonly pmcid?: string | null;
  readonly title?: string | null;
  readonly journal?: string | null;
  readonly year?: number | null;
  readonly citation_count?: number | null;
  readonly source_data_url?: string | null;
  readonly blacklight_overlap?: boolean;
  readonly retraction_notices?: ReadonlyArray<string>;
  readonly disclosure_screen?: {
    readonly verdict?: string;
    readonly hard_disclosure_count?: number;
    readonly context_disclosure_count?: number;
    readonly hard_matches?: ReadonlyArray<unknown>;
    readonly context_matches?: ReadonlyArray<unknown>;
  };
  readonly n_matching_series?: number;
  readonly hits?: ReadonlyArray<RawHitRow>;
}

interface AuditFindingRow {
  readonly slug: string;
  readonly audit_verdict?: string;
  readonly triage_verdict_before_audit?: string;
  readonly doi?: string | null;
  readonly pmcid?: string | null;
  readonly journal?: string | null;
  readonly published_date?: string | null;
  readonly citation_count_crossref?: number | null;
  readonly title?: string | null;
  readonly source_axis?: string | null;
  readonly source_data_url?: string | null;
  readonly recipe_path?: string | null;
  readonly blacklight_overlap?: boolean;
  readonly retraction_or_correction_notice?: boolean;
  readonly disclosure_audit?: string | null;
  readonly exclusion_rationale?: string | null;
  readonly primary_generator?: string | null;
  readonly seeds_verified?: ReadonlyArray<number>;
  readonly transforms_triggered?: ReadonlyArray<string>;
  readonly headline_series?: {
    readonly sheet?: string;
    readonly column?: string;
    readonly n_points?: number;
    readonly seed?: number;
    readonly offset?: number;
    readonly exact_formula?: string;
    readonly max_abs_err?: number;
    readonly log10_p_adj_scanner?: number;
  };
}

function readRawHitsJsonl(resultsDir: string, filePath: string): ReadonlyArray<RawHitRow> {
  const text = safeReadText(resultsDir, filePath);
  if (!text) return [];
  const rows: RawHitRow[] = [];
  for (const line of text.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    try {
      const parsed = JSON.parse(trimmed) as RawHitRow;
      if (parsed && typeof parsed === "object") {
        rows.push(parsed);
      }
    } catch {
      // Ignore malformed trailing JSONL line during active write.
    }
  }
  return rows;
}

function groupRawHitsByCandidate(rows: ReadonlyArray<RawHitRow>): ReadonlyArray<TriageCandidateRow> {
  const byKey = new Map<string, RawHitRow[]>();
  for (const row of rows) {
    const key = row.doi || row.pmcid || row.source_data_url || row.source_url || row.slug || row.title || "unknown";
    const list = byKey.get(key) ?? [];
    list.push(row);
    byKey.set(key, list);
  }
  const out: TriageCandidateRow[] = [];
  for (const [key, hits] of byKey.entries()) {
    const first = hits[0]!;
    out.push({
      slug: first.slug || slugify(key),
      group_key: key,
      verdict: "raw_stage_hit_untriaged",
      source_axis: first.source_axis ?? first.campaign_source ?? null,
      doi: first.doi ?? null,
      pmcid: first.pmcid ?? null,
      title: first.title ?? null,
      source_data_url: first.source_data_url ?? first.source_url ?? null,
      n_matching_series: hits.length,
      hits,
    });
  }
  return out;
}

function matchesQuery(
  queryNorm: string,
  querySlug: string,
  item: {
    readonly slug?: string | null;
    readonly doi?: string | null;
    readonly pmcid?: string | null;
    readonly group_key?: string | null;
  },
): boolean {
  const candidates = [item.slug, item.doi, item.pmcid, item.group_key].filter(
    (x): x is string => typeof x === "string" && x.length > 0,
  );
  for (const c of candidates) {
    const cNorm = normalizeLookupKey(c);
    if (cNorm === queryNorm || slugify(cNorm) === querySlug) {
      return true;
    }
  }
  return false;
}

function buildSeriesSamples(
  triage: TriageCandidateRow | null,
  audit: AuditFindingRow | null,
  extraSecrets: ReadonlyArray<string>,
): ReadonlyArray<DossierSeriesSample> {
  const hits = triage?.hits ?? [];
  if (hits.length > 0) {
    return hits.slice(0, 6).map((h) => ({
      source_pdf_page: Number.isSafeInteger(h.source_pdf_page) ? h.source_pdf_page : undefined,
      drawing_id: typeof h.drawing_id === "string"
        ? redactSecrets(h.drawing_id, extraSecrets).slice(0, 96)
        : Number.isSafeInteger(h.drawing_id) ? h.drawing_id : undefined,
      geometry_kind: typeof h.geometry_kind === "string"
        ? redactSecrets(h.geometry_kind, extraSecrets).slice(0, 64) : undefined,
      quantization_step_pt: Number.isFinite(h.quantization_step_pt) ? h.quantization_step_pt : undefined,
      missing_indices_count: Array.isArray(h.missing_indices) ? h.missing_indices.length : undefined,
      sheet: String(h.sheet ?? ""),
      column: String(h.column ?? ""),
      orientation: String(h.orientation ?? "column"),
      generator: String(h.generator ?? h.engine ?? audit?.primary_generator ?? "unknown"),
      seed: typeof h.seed === "number" ? h.seed : null,
      offset: typeof h.offset === "number" ? h.offset : null,
      transform: String(h.transform ?? "raw"),
      n_points: typeof h.n_points === "number" ? h.n_points : null,
      pearson_r: typeof h.pearson_r === "number" ? h.pearson_r : null,
      log10_p_adj: typeof h.log10_p_adj === "number" ? h.log10_p_adj : null,
      max_abs_err: typeof h.max_abs_err === "number" ? h.max_abs_err : null,
      // Gapped PDF recipes can embed thousands of indices. Never return a partial formula.
      exact_formula: h.source_pdf_page != null && (h.reproducible_snippet?.length ?? 0) > 1024
        ? null : h.reproducible_snippet ?? null,
      sample_values: Array.isArray(h.sample_values) ? h.sample_values.slice(0, 10) : [],
    }));
  }

  if (audit?.headline_series) {
    const hs = audit.headline_series;
    return [
      {
        sheet: hs.sheet ?? "",
        column: hs.column ?? "",
        orientation: "column",
        generator: audit.primary_generator ?? "unknown",
        seed: typeof hs.seed === "number" ? hs.seed : null,
        offset: typeof hs.offset === "number" ? hs.offset : null,
        transform: audit.transforms_triggered?.[0] ?? "raw",
        n_points: typeof hs.n_points === "number" ? hs.n_points : null,
        pearson_r: null,
        log10_p_adj: typeof hs.log10_p_adj_scanner === "number" ? hs.log10_p_adj_scanner : null,
        max_abs_err: typeof hs.max_abs_err === "number" ? hs.max_abs_err : null,
        exact_formula: hs.exact_formula ?? null,
        sample_values: [],
      },
    ];
  }
  return [];
}

function buildDossier(
  resultsDir: string,
  recipesDir: string,
  triage: TriageCandidateRow | null,
  audit: AuditFindingRow | null,
  extraSecrets: ReadonlyArray<string>,
): ForensicCaseDossier {
  const slug = audit?.slug ?? triage?.slug ?? "unknown";
  const doi = audit?.doi ?? triage?.doi ?? null;
  const pmcid = audit?.pmcid ?? triage?.pmcid ?? null;
  const hits = triage?.hits ?? [];

  const pearsonVals = hits
    .map((h) => h.pearson_r)
    .filter((v): v is number => typeof v === "number" && Number.isFinite(v));
  const logPVals = hits
    .map((h) => h.log10_p_adj)
    .filter((v): v is number => typeof v === "number" && Number.isFinite(v));
  if (
    audit?.headline_series?.log10_p_adj_scanner !== undefined &&
    Number.isFinite(audit.headline_series.log10_p_adj_scanner)
  ) {
    logPVals.push(audit.headline_series.log10_p_adj_scanner);
  }
  const errVals = hits
    .map((h) => h.max_abs_err)
    .filter((v): v is number => typeof v === "number" && Number.isFinite(v));
  if (
    audit?.headline_series?.max_abs_err !== undefined &&
    Number.isFinite(audit.headline_series.max_abs_err)
  ) {
    errVals.push(audit.headline_series.max_abs_err);
  }
  const ratioVals = hits
    .map((h) => h.exact_match_ratio)
    .filter((v): v is number => typeof v === "number" && Number.isFinite(v));
  const clippedVals = hits
    .map((h) => h.clipped_dropped)
    .filter((v): v is number => typeof v === "number" && Number.isFinite(v));

  const transforms = new Set<string>(audit?.transforms_triggered ?? []);
  for (const h of hits) {
    if (h.transform) transforms.add(h.transform);
  }

  const seeds = new Set<number>(audit?.seeds_verified ?? []);
  for (const h of hits) {
    if (typeof h.seed === "number" && Number.isFinite(h.seed)) {
      seeds.add(h.seed);
    }
  }

  const cachedMethods = extractMethodsExcerptFromCache(resultsDir, pmcid);
  const methodsExcerpt =
    cachedMethods ??
    audit?.disclosure_audit ??
    audit?.exclusion_rationale ??
    "No cached full-text XML Methods section found locally; inspect primary paper text before making disclosure claims.";

  const crossrefCache = readCrossrefFromCache(resultsDir, doi);
  const retractionNotices = Array.from(
    new Set([
      ...(triage?.retraction_notices ?? []),
      ...(crossrefCache?.retraction_notices ?? []),
    ]),
  );

  // Verify recipe path strictly inside recipesDir
  let verifiedRecipePath: string | null = null;
  const candidateRecipeName = audit?.recipe_path
    ? audit.recipe_path.replace(/^recipes\//, "")
    : `${slug}.py`;
  const pdfHit = hits.some(h => h.source_pdf_page != null || h.geometry_kind != null);
  if ((!pdfHit || audit?.recipe_path) && /^[a-z0-9_]+\.py$/i.test(candidateRecipeName)) {
    const fullRecipe = assertPathWithinRoot(recipesDir, join(recipesDir, candidateRecipeName));
    if (fullRecipe && existsSync(fullRecipe)) {
      verifiedRecipePath = `recipes/${candidateRecipeName}`;
    }
  }

  const dossier: ForensicCaseDossier = {
    metadata: {
      slug,
      doi,
      pmcid,
      title: audit?.title ?? triage?.title ?? null,
      journal: audit?.journal ?? triage?.journal ?? crossrefCache?.journal ?? null,
      published_date:
        audit?.published_date ??
        crossrefCache?.published_date ??
        (triage?.year ? String(triage.year) : null),
      source_axis: audit?.source_axis ?? triage?.source_axis ?? null,
      source_data_url: audit?.source_data_url ?? triage?.source_data_url ?? null,
      audit_verdict: audit?.audit_verdict ?? null,
      triage_verdict: triage?.verdict ?? audit?.triage_verdict_before_audit ?? null,
      recipe_path: verifiedRecipePath,
    },
    matched_series_sample: buildSeriesSamples(triage, audit, extraSecrets),
    residual_stats: {
      n_matching_series: triage?.n_matching_series ?? hits.length,
      best_pearson_r: pearsonVals.length > 0 ? Math.max(...pearsonVals) : null,
      min_log10_p_adj: logPVals.length > 0 ? Math.min(...logPVals) : null,
      min_max_abs_err: errVals.length > 0 ? Math.min(...errVals) : null,
      best_exact_match_ratio: ratioVals.length > 0 ? Math.max(...ratioVals) : null,
      max_clipped_dropped: clippedVals.length > 0 ? Math.max(...clippedVals) : 0,
      transforms_triggered: Array.from(transforms),
      seeds_verified: Array.from(seeds).sort((a, b) => a - b),
    },
    methods_excerpt: methodsExcerpt,
    crossref_status: {
      checked:
        crossrefCache !== null ||
        audit?.citation_count_crossref !== undefined ||
        triage?.citation_count !== undefined,
      citation_count:
        audit?.citation_count_crossref ??
        triage?.citation_count ??
        crossrefCache?.citation_count ??
        null,
      retraction_or_correction_notice:
        Boolean(audit?.retraction_or_correction_notice) || retractionNotices.length > 0,
      retraction_notices: retractionNotices,
      journal: audit?.journal ?? triage?.journal ?? crossrefCache?.journal ?? null,
      published_date:
        audit?.published_date ??
        crossrefCache?.published_date ??
        (triage?.year ? String(triage.year) : null),
    },
    disclosure_flags: {
      blacklight_overlap: Boolean(audit?.blacklight_overlap ?? triage?.blacklight_overlap ?? false),
      hard_disclosure_count: triage?.disclosure_screen?.hard_disclosure_count ?? 0,
      context_disclosure_count: triage?.disclosure_screen?.context_disclosure_count ?? 0,
      disclosure_audit: audit?.disclosure_audit ?? audit?.exclusion_rationale ?? null,
      hard_matches: (triage?.disclosure_screen?.hard_matches ?? []).slice(0, 8),
      context_matches: (triage?.disclosure_screen?.context_matches ?? []).slice(0, 8),
    },
  };

  return redactDeep(dossier, extraSecrets);
}

export function makeDossierReader(
  config: BrokerConfigData,
  ledger: BrokerLedgerService,
): DossierReaderService {
  const resultsDir = resolve(config.prngForensicsDir, "results");
  const auditDir = resolve(config.prngForensicsDir, "audit");
  const recipesDir = resolve(config.prngForensicsDir, "recipes");
  const extraSecrets = [config.authToken];

  const loadCorpusIndexes = () => {
    const verifiedRaw = safeReadJson(auditDir, join(auditDir, "verified_findings.json")) as {
      verified_findings?: AuditFindingRow[];
      excluded_controls?: AuditFindingRow[];
    } | null;
    const auditItems: AuditFindingRow[] = [
      ...(Array.isArray(verifiedRaw?.verified_findings) ? verifiedRaw.verified_findings : []),
      ...(Array.isArray(verifiedRaw?.excluded_controls) ? verifiedRaw.excluded_controls : []),
    ];

    const triageRaw = safeReadJson(resultsDir, join(resultsDir, "triage_candidates.json")) as {
      candidates?: TriageCandidateRow[];
    } | null;
    const triageItems: TriageCandidateRow[] = Array.isArray(triageRaw?.candidates)
      ? triageRaw.candidates
      : [];

    return { auditItems, triageItems };
  };

  const getDossier: DossierReaderService["getDossier"] = (input) =>
    Effect.gen(function* () {
      const { auditItems, triageItems } = loadCorpusIndexes();

      if (input.doi_or_slug) {
        const cleanQuery = yield* assertSafeIdentifier(input.doi_or_slug);
        const queryNorm = normalizeLookupKey(cleanQuery);
        const querySlug = slugify(queryNorm);

        const auditMatch = auditItems.find((a) => matchesQuery(queryNorm, querySlug, a)) ?? null;
        let triageMatch = triageItems.find((t) => matchesQuery(queryNorm, querySlug, t)) ?? null;

        if (!auditMatch && !triageMatch) {
          const rawGrouped = groupRawHitsByCandidate(
            readRawHitsJsonl(resultsDir, join(resultsDir, "raw_hits.jsonl")),
          );
          triageMatch = rawGrouped.find((g) => matchesQuery(queryNorm, querySlug, g)) ?? null;
        }

        if (!auditMatch && !triageMatch) {
          const available = Array.from(
            new Set([
              ...auditItems.map((a) => a.doi || a.slug),
              ...triageItems.map((t) => t.doi || t.slug),
            ]),
          ).slice(0, 15);
          return yield* Effect.fail(
            new NotFoundError({
              message: `No forensic dossier found for '${cleanQuery}'. Available examples: ${available.join(", ")}`,
            }),
          );
        }

        return buildDossier(resultsDir, recipesDir, triageMatch, auditMatch, extraSecrets);
      }

      if (input.job_id) {
        const job = yield* ledger.getJob(input.job_id);
        if (job.dry_run) {
          return yield* Effect.fail(new NotFoundError({ message: "Dry runs do not produce dossiers." }));
        }
        const idx = input.candidate_index ?? 0;
        const stageRawHits = readRawHitsJsonl(
          resultsDir,
          join(resultsDir, job.stage_name, "raw_hits.jsonl"),
        );
        const stageCandidates = groupRawHitsByCandidate(stageRawHits);
        if (stageCandidates.length === 0) {
          return yield* Effect.fail(
            new NotFoundError({
              message: `Job '${job.job_id}' (stage '${job.stage_name}') has no raw hits recorded yet.`,
            }),
          );
        }
        const selected = stageCandidates[idx];
        if (!selected) {
          return yield* Effect.fail(
            new NotFoundError({
              message: `candidate_index ${idx} out of range for job '${job.job_id}' (${stageCandidates.length} candidate(s) available).`,
            }),
          );
        }
        // A global spreadsheet audit of the same DOI is not evidence for a PDF hit.
        if (job.mode === "pdf_vector_v1" || selected.hits?.some(h => h.source_pdf_page != null)) {
          return buildDossier(resultsDir, recipesDir, selected, null, extraSecrets);
        }
        const queryNorm = normalizeLookupKey(selected.doi || selected.slug);
        const querySlug = slugify(queryNorm);
        const auditMatch = auditItems.find((a) => matchesQuery(queryNorm, querySlug, a)) ?? null;
        const triageMatch =
          triageItems.find((t) => matchesQuery(queryNorm, querySlug, t)) ?? selected;
        return buildDossier(resultsDir, recipesDir, triageMatch, auditMatch, extraSecrets);
      }

      // Fallback: candidate_index into global triage_candidates.json
      const idx = input.candidate_index ?? 0;
      const selected = triageItems[idx];
      if (!selected) {
        return yield* Effect.fail(
          new NotFoundError({
            message: `candidate_index ${idx} out of range (${triageItems.length} triaged candidate(s) available).`,
          }),
        );
      }
      const queryNorm = normalizeLookupKey(selected.doi || selected.slug);
      const querySlug = slugify(queryNorm);
      const auditMatch = auditItems.find((a) => matchesQuery(queryNorm, querySlug, a)) ?? null;
      return buildDossier(resultsDir, recipesDir, selected, auditMatch, extraSecrets);
    });

  return { getDossier };
}

export const DossierReaderLive = Layer.effect(
  DossierReader,
  Effect.gen(function* () {
    const cfg = yield* BrokerConfig;
    const ledger = yield* BrokerLedger;
    return makeDossierReader(cfg, ledger);
  }),
);
