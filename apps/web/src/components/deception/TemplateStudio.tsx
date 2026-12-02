import { useEffect, useMemo, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  AlertTriangle, Archive, ArchiveRestore, CheckCircle2, Copy, FlaskConical, History, Plus, Rocket, Search, Trash2, Undo2, XCircle,
} from "lucide-react";
import { apiFetch } from "../../lib/api";
import { formatDateTime, timeAgo } from "../../lib/time";
import { toast } from "../../lib/toast";
import type {
  ManifestValidation, StudioDetail, StudioList, StudioTemplate, TemplateManifest, TemplateTestResult,
} from "../../types";
import {
  Badge, Button, Card, CardHeader, Drawer, ErrorState, Field, Input, Menu, Modal, Segmented, Select, Skeleton, Textarea, cn,
} from "../ui/primitives";
import { ASSET_TYPES, CATEGORY_LABEL, CONTENT_TYPES, EVENTS } from "./templateMeta";

const INVALIDATE = ["studio-templates", "studio-template", "mirage-templates"];

interface EditorRoute {
  id: string;
  path: string;
  status: number;
  content_type: string;
  event: string;
  body: string;
}
interface Editor extends Omit<TemplateManifest, "routes" | "tags" | "mitre"> {
  tags: string;
  mitre: string;
  routes: EditorRoute[];
}

let seq = 0;
const nextId = () => `r${++seq}`;

function toEditor(m: TemplateManifest): Editor {
  return {
    ...m,
    tags: m.tags.join(", "),
    mitre: m.mitre.join(", "),
    routes: Object.entries(m.routes).map(([path, r]) => ({
      id: nextId(),
      path,
      status: r.status,
      content_type: r.content_type,
      event: r.event,
      body: typeof r.body === "string" ? r.body : JSON.stringify(r.body, null, 2),
    })),
  };
}

function toManifest(e: Editor): TemplateManifest {
  const routes: TemplateManifest["routes"] = {};
  for (const r of e.routes) {
    let body: unknown = r.body;
    if (r.content_type === "application/json") {
      try {
        body = r.body.trim() ? JSON.parse(r.body) : {};
      } catch {
        body = r.body; // the server reports invalid JSON against this route
      }
    }
    routes[r.path] = { status: Number(r.status), content_type: r.content_type, event: r.event, body };
  }
  const list = (s: string) => s.split(",").map((x) => x.trim()).filter(Boolean);
  return {
    schema: e.schema,
    name: e.name,
    category: e.category,
    description: e.description,
    endpoint_prefix: e.endpoint_prefix,
    tags: list(e.tags),
    mitre: list(e.mitre),
    parameters: e.parameters,
    routes,
  };
}

function useDebounced<T>(value: T, ms = 500) {
  const [v, setV] = useState(value);
  useEffect(() => {
    const t = window.setTimeout(() => setV(value), ms);
    return () => window.clearTimeout(t);
  }, [value, ms]);
  return v;
}

function statusBadge(t: Pick<StudioTemplate, "status" | "source" | "has_draft">) {
  if (t.source === "builtin") return <Badge>Built-in</Badge>;
  if (t.status === "archived") return <Badge variant="neutral">Archived</Badge>;
  if (t.status === "draft") return <Badge variant="warning">Draft</Badge>;
  return (
    <span className="inline-flex items-center gap-1">
      <Badge variant="success">Published</Badge>
      {t.has_draft && <Badge variant="warning">Draft changes</Badge>}
    </span>
  );
}

/** Deception template studio: the library lures are made from, with custom versioned templates. */
export function TemplateStudio() {
  const qc = useQueryClient();
  const [type, setType] = useState("all");
  const [search, setSearch] = useState("");
  const [open, setOpen] = useState<string | null>(null);
  const [creating, setCreating] = useState(false);
  const listQ = useQuery({ queryKey: ["studio-templates"], queryFn: () => apiFetch<StudioList>("/mirage/studio/templates") });

  const duplicate = useMutation({
    mutationFn: (from: string) => apiFetch<StudioDetail>("/mirage/studio/templates", { method: "POST", body: JSON.stringify({ from_template: from }) }),
    meta: { errorMessage: "Couldn't duplicate the template" },
    onSuccess: (d) => {
      toast.success(`Created ${d.name}`, "It is a draft until you test and publish it.");
      INVALIDATE.forEach((k) => qc.invalidateQueries({ queryKey: [k] }));
      setOpen(d.template_id);
    },
  });

  const templates = listQ.data?.templates ?? [];
  const counts = useMemo(() => {
    const c: Record<string, number> = { all: templates.length };
    templates.forEach((t) => (c[t.asset_type] = (c[t.asset_type] ?? 0) + 1));
    return c;
  }, [templates]);
  const visible = templates
    .filter((t) => type === "all" || t.asset_type === type)
    .filter((t) => {
      const q = search.toLowerCase();
      return !q || t.name.toLowerCase().includes(q) || t.tags.some((x) => x.includes(q)) || (CATEGORY_LABEL[t.category] ?? "").toLowerCase().includes(q);
    });

  return (
    <div className="space-y-5">
      <Card className="p-5">
        <CardHeader
          title="Templates"
          description="The library lures are made from. Built-in templates ship with the platform; your own are versioned, tested and published before anyone can deploy them."
          actions={
            <Button onClick={() => setCreating(true)}>
              <Plus className="h-4 w-4" /> New template
            </Button>
          }
        />
        <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
          <div className="max-w-full overflow-x-auto">
            <Segmented
              label="Filter templates by asset type"
              value={type}
              onChange={setType}
              options={[
                { value: "all", label: "All", count: counts.all ?? 0 },
                ...ASSET_TYPES.filter((a) => counts[a.id]).map((a) => ({ value: a.id, label: a.label.split(" ")[0], count: counts[a.id] })),
              ]}
            />
          </div>
          <div className="relative w-full sm:w-64">
            <Search className="pointer-events-none absolute top-1/2 left-2.5 h-3.5 w-3.5 -translate-y-1/2 text-[var(--text-muted)]" />
            <Input value={search} onChange={(e) => setSearch(e.target.value)} placeholder="Search name, type or tag" className="pl-8" />
          </div>
        </div>

        {listQ.error ? (
          <ErrorState error={listQ.error} onRetry={() => listQ.refetch()} />
        ) : listQ.isLoading ? (
          <div className="space-y-2">
            {Array.from({ length: 5 }, (_, i) => (
              <Skeleton key={i} className="h-14" />
            ))}
          </div>
        ) : visible.length === 0 ? (
          <p className="py-8 text-center text-[13px] text-[var(--text-muted)]">No templates match this filter.</p>
        ) : (
          <div className="-mx-5 overflow-x-auto">
            <table className="w-full min-w-[760px] text-left text-[13px]">
              <thead>
                <tr className="border-y border-[var(--border-subtle)] text-[12.5px] whitespace-nowrap text-[var(--text-muted)]">
                  <th className="px-5 py-2 font-medium">Template</th>
                  <th className="px-3 py-2 font-medium">Status</th>
                  <th className="px-3 py-2 text-right font-medium" title="Live lures / all lures made from it">Lures</th>
                  <th className="px-3 py-2 text-right font-medium">Sessions</th>
                  <th className="px-3 py-2 text-right font-medium" title="Detections at 80% confidence or more">Detections</th>
                  <th className="px-5 py-2 text-right font-medium">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--border-subtle)]">
                {visible.map((t) => (
                  <tr key={t.template_id} className="hover:bg-[var(--bg-elevated)]/40">
                    <td className="px-5 py-3">
                      <button className="cursor-pointer text-left font-medium hover:underline" onClick={() => setOpen(t.template_id)}>
                        {t.name}
                      </button>
                      <div className="mt-0.5 flex flex-wrap items-center gap-x-2 text-[12px] text-[var(--text-muted)]">
                        <span>{CATEGORY_LABEL[t.category] ?? t.category}</span>
                        <span>{t.version}</span>
                        <span>
                          {t.routes.length} route{t.routes.length === 1 ? "" : "s"}
                        </span>
                        {t.dynamic && <span>answers dynamically</span>}
                      </div>
                    </td>
                    <td className="px-3 py-3">{statusBadge(t)}</td>
                    <td className="tabular px-3 py-3 text-right">
                      {t.usage.live}
                      <span className="text-[var(--text-muted)]"> / {t.usage.lures}</span>
                    </td>
                    <td className="tabular px-3 py-3 text-right">{t.usage.sessions}</td>
                    <td className="tabular px-3 py-3 text-right">{t.usage.detections}</td>
                    <td className="px-5 py-3">
                      <div className="flex justify-end gap-1">
                        <Button size="sm" variant="secondary" onClick={() => setOpen(t.template_id)}>
                          {t.source === "builtin" ? "View" : "Edit"}
                        </Button>
                        {!t.dynamic && (
                          <Button
                            size="sm"
                            variant="ghost"
                            title="Make an editable copy"
                            aria-label={`Duplicate ${t.name}`}
                            disabled={duplicate.isPending}
                            onClick={() => duplicate.mutate(t.template_id)}
                          >
                            <Copy className="h-3.5 w-3.5" />
                          </Button>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>

      {creating && (
        <NewTemplateModal
          categories={listQ.data?.custom_categories ?? []}
          builtins={templates.filter((t) => t.source === "builtin" && !t.dynamic)}
          onClose={() => setCreating(false)}
          onCreated={(key) => {
            setCreating(false);
            setOpen(key);
          }}
        />
      )}
      {open && <TemplateEditor key={open} templateKey={open} onClose={() => setOpen(null)} onDuplicate={(k) => duplicate.mutate(k)} />}
    </div>
  );
}

function NewTemplateModal({
  categories,
  builtins,
  onClose,
  onCreated,
}: {
  categories: string[];
  builtins: StudioTemplate[];
  onClose: () => void;
  onCreated: (key: string) => void;
}) {
  const qc = useQueryClient();
  const [name, setName] = useState("");
  const [start, setStart] = useState("blank");
  const [category, setCategory] = useState("synthetic_rest_api");
  const create = useMutation({
    mutationFn: () =>
      apiFetch<StudioDetail>("/mirage/studio/templates", {
        method: "POST",
        body: JSON.stringify(start === "blank" ? { category, name: name || undefined } : { from_template: start, name: name || undefined }),
      }),
    meta: { errorMessage: "Couldn't create the template" },
    onSuccess: (d) => {
      INVALIDATE.forEach((k) => qc.invalidateQueries({ queryKey: [k] }));
      onCreated(d.template_id);
    },
  });
  return (
    <Modal
      open
      onClose={onClose}
      title="New template"
      description="Start from scratch or from a built-in template. It stays a draft until it passes its test and you publish it."
      footer={
        <>
          <Button variant="secondary" onClick={onClose}>
            Cancel
          </Button>
          <Button onClick={() => create.mutate()} disabled={create.isPending}>
            {create.isPending ? "Creating…" : "Create draft"}
          </Button>
        </>
      }
    >
      <div className="space-y-4">
        <Field label="Name">
          <Input value={name} onChange={(e) => setName(e.target.value)} placeholder="Payroll export API" />
        </Field>
        <Field label="Start from">
          <Select value={start} onChange={(e) => setStart(e.target.value)}>
            <option value="blank">A blank template</option>
            {builtins.map((b) => (
              <option key={b.template_id} value={b.template_id}>
                Copy of {b.name}
              </option>
            ))}
          </Select>
        </Field>
        {start === "blank" && (
          <Field label="Type" hint="AI lures answer dynamically and are built-in only.">
            <Select value={category} onChange={(e) => setCategory(e.target.value)}>
              {categories.map((c) => (
                <option key={c} value={c}>
                  {CATEGORY_LABEL[c] ?? c}
                </option>
              ))}
            </Select>
          </Field>
        )}
      </div>
    </Modal>
  );
}

function TemplateEditor({ templateKey, onClose, onDuplicate }: { templateKey: string; onClose: () => void; onDuplicate: (k: string) => void }) {
  const qc = useQueryClient();
  const [tab, setTab] = useState<"design" | "preview" | "versions">("design");
  const detailQ = useQuery({
    queryKey: ["studio-template", templateKey],
    queryFn: () => apiFetch<StudioDetail>(`/mirage/studio/templates/${templateKey}`),
  });
  const d = detailQ.data;
  const builtin = d?.source === "builtin";
  const archived = d?.status === "archived";
  const readOnly = builtin || archived;
  const source = builtin ? d?.manifest : (d?.draft?.manifest ?? d?.published?.manifest);
  const [editor, setEditor] = useState<Editor | null>(null);
  const [note, setNote] = useState("");
  const [test, setTest] = useState<TemplateTestResult | null>(null);

  useEffect(() => {
    if (source && !editor) setEditor(toEditor(source));
  }, [source, editor]);

  const manifest = editor ? toManifest(editor) : null;
  const dirty = !!(manifest && source && JSON.stringify(manifest) !== JSON.stringify(toManifest(toEditor(source))));
  const debounced = useDebounced(manifest ? JSON.stringify(manifest) : "", 500);
  const validation = useQuery({
    queryKey: ["studio-validate", debounced],
    queryFn: () => apiFetch<ManifestValidation>("/mirage/studio/validate", { method: "POST", body: JSON.stringify({ manifest: JSON.parse(debounced) }) }),
    enabled: !!debounced && !readOnly,
    staleTime: Infinity,
  });

  const refresh = (next?: StudioDetail) => {
    INVALIDATE.forEach((k) => qc.invalidateQueries({ queryKey: [k] }));
    if (next) qc.setQueryData(["studio-template", templateKey], next);
  };
  const save = useMutation({
    mutationFn: () =>
      apiFetch<StudioDetail>(`/mirage/studio/templates/${templateKey}/draft`, { method: "PUT", body: JSON.stringify({ manifest, change_note: note }) }),
    meta: { errorMessage: "Couldn't save the draft" },
    onSuccess: (next) => {
      toast.success("Draft saved");
      setTest(null);
      refresh(next);
      setEditor(toEditor(next.draft!.manifest!));
    },
  });
  const runTest = useMutation({
    mutationFn: async () => {
      if (dirty) {
        const next = await apiFetch<StudioDetail>(`/mirage/studio/templates/${templateKey}/draft`, {
          method: "PUT",
          body: JSON.stringify({ manifest, change_note: note }),
        });
        setEditor(toEditor(next.draft!.manifest!));
      }
      return apiFetch<TemplateTestResult>(`/mirage/studio/templates/${templateKey}/test`, { method: "POST", body: "{}" });
    },
    meta: { errorMessage: "Couldn't run the test" },
    onSuccess: (r) => {
      setTest(r);
      r.ok ? toast.success("Test passed", "You can publish this draft.") : toast.error("Test failed", "Fix the items marked below.");
      refresh();
    },
  });
  const publish = useMutation({
    mutationFn: () => apiFetch<StudioDetail>(`/mirage/studio/templates/${templateKey}/publish`, { method: "POST" }),
    meta: { errorMessage: "Couldn't publish" },
    onSuccess: (next) => {
      toast.success(`Published v${next.published_version}`, "New lures can use it now. Existing lures keep their version until you upgrade them.");
      setTest(null);
      refresh(next);
    },
  });
  const act = useMutation({
    mutationFn: ({ path, method = "POST", body }: { path: string; method?: string; body?: unknown; done: string }) =>
      apiFetch<StudioDetail>(`/mirage/studio/templates/${templateKey}${path}`, { method, body: body ? JSON.stringify(body) : undefined }),
    meta: { errorMessage: "That action failed" },
    onSuccess: (next, v) => {
      toast.success(v.done);
      refresh(next);
      const m = next.draft?.manifest ?? next.published?.manifest;
      if (m) setEditor(toEditor(m));
    },
  });

  const draftTested = d?.draft?.test_ok && !dirty;
  const shownTest = test ?? d?.draft?.test ?? null;
  const patch = (p: Partial<Editor>) => setEditor((e) => (e ? { ...e, ...p } : e));
  const patchRoute = (id: string, p: Partial<EditorRoute>) =>
    setEditor((e) => (e ? { ...e, routes: e.routes.map((r) => (r.id === id ? { ...r, ...p } : r)) } : e));

  return (
    <Drawer
      open
      onClose={onClose}
      width="max-w-3xl"
      title={d?.name ?? "Template"}
      description={
        builtin
          ? "Built-in template. Duplicate it to make an editable copy."
          : archived
            ? "Archived: hidden from the lure wizard. Lures made from it keep running."
            : d?.published_version
              ? `Published v${d.published_version}${d.draft ? `, draft v${d.draft.version} in progress` : ""}.`
              : "Unpublished draft."
      }
      footer={
        builtin ? (
          <>
            <Button variant="secondary" onClick={onClose}>
              Close
            </Button>
            {!d?.dynamic && (
              <Button onClick={() => onDuplicate(templateKey)}>
                <Copy className="h-4 w-4" /> Duplicate to edit
              </Button>
            )}
          </>
        ) : archived ? (
          <>
            <Button variant="secondary" onClick={onClose}>
              Close
            </Button>
            <Button onClick={() => act.mutate({ path: "/archive", body: { action: "restore" }, done: "Template restored" })}>
              <ArchiveRestore className="h-4 w-4" /> Restore
            </Button>
          </>
        ) : (
          <>
            <Menu
              items={[
                ...(d?.draft && d.published_version
                  ? [{ label: "Discard draft", icon: Undo2, onSelect: () => act.mutate({ path: "/draft", method: "DELETE", done: "Draft discarded" }) }]
                  : []),
                { label: "Duplicate", icon: Copy, onSelect: () => onDuplicate(templateKey) },
                {
                  label: "Archive",
                  icon: Archive,
                  tone: "danger" as const,
                  separatorBefore: true,
                  onSelect: () => act.mutate({ path: "/archive", body: { action: "archive" }, done: "Template archived" }),
                },
              ]}
            />
            <span className="flex-1" />
            <Button variant="secondary" onClick={() => save.mutate()} disabled={!dirty || save.isPending}>
              {save.isPending ? "Saving…" : "Save draft"}
            </Button>
            <Button variant="secondary" onClick={() => runTest.mutate()} disabled={runTest.isPending || (!d?.draft && !dirty)}>
              <FlaskConical className="h-4 w-4" /> {runTest.isPending ? "Testing…" : "Test"}
            </Button>
            <Button
              onClick={() => publish.mutate()}
              disabled={!draftTested || publish.isPending}
              title={draftTested ? "Publish this draft" : "Run a passing test on the saved draft first"}
            >
              <Rocket className="h-4 w-4" /> Publish
            </Button>
          </>
        )
      }
    >
      {detailQ.error ? (
        <ErrorState error={detailQ.error} onRetry={() => detailQ.refetch()} />
      ) : !editor || !d ? (
        <div className="space-y-3">
          <Skeleton className="h-10" />
          <Skeleton className="h-40" />
        </div>
      ) : (
        <div className="space-y-5">
          <Segmented
            label="Template editor"
            value={tab}
            onChange={setTab}
            options={[
              { value: "design", label: readOnly ? "Contents" : "Design" },
              { value: "preview", label: "Preview" },
              ...(builtin ? [] : [{ value: "versions" as const, label: "Versions", count: d.versions.length }]),
            ]}
          />
          {tab === "design" && (
            <DesignTab
              editor={editor}
              readOnly={readOnly}
              patch={patch}
              patchRoute={patchRoute}
              validation={readOnly ? undefined : validation.data}
              test={shownTest}
              note={note}
              setNote={setNote}
              dirty={dirty}
            />
          )}
          {tab === "preview" && manifest && <PreviewTab manifest={manifest} />}
          {tab === "versions" && (
            <VersionsTab detail={d} onRestore={(v) => act.mutate({ path: `/versions/${v}/restore`, done: `Restored v${v} as a new draft` })} />
          )}
        </div>
      )}
    </Drawer>
  );
}

function Problems({ validation, dirty }: { validation?: ManifestValidation; dirty: boolean }) {
  if (!validation) return null;
  if (validation.ok && validation.warnings.length === 0)
    return (
      <p className="flex items-center gap-1.5 text-[12.5px] text-[var(--ok)]">
        <CheckCircle2 className="h-3.5 w-3.5" /> Valid{dirty ? " (unsaved changes)" : ""}
      </p>
    );
  return (
    <ul className="space-y-1 rounded-[var(--radius-inner)] border border-[var(--border-subtle)] p-3 text-[12.5px]">
      {validation.errors.map((e) => (
        <li key={e} className="flex gap-1.5 text-[var(--heat-2)]">
          <XCircle className="mt-0.5 h-3.5 w-3.5 shrink-0" /> {e}
        </li>
      ))}
      {validation.warnings.map((w) => (
        <li key={w} className="flex gap-1.5 text-[var(--heat-1)]">
          <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" /> {w}
        </li>
      ))}
    </ul>
  );
}

function DesignTab({
  editor,
  readOnly,
  patch,
  patchRoute,
  validation,
  test,
  note,
  setNote,
  dirty,
}: {
  editor: Editor;
  readOnly: boolean;
  patch: (p: Partial<Editor>) => void;
  patchRoute: (id: string, p: Partial<EditorRoute>) => void;
  validation?: ManifestValidation;
  test: TemplateTestResult | null;
  note: string;
  setNote: (s: string) => void;
  dirty: boolean;
}) {
  const [openRoute, setOpenRoute] = useState<string | null>(editor.routes[0]?.id ?? null);
  const params = editor.parameters;
  const setParam = (i: number, p: Partial<(typeof params)[number]>) => patch({ parameters: params.map((x, j) => (j === i ? { ...x, ...p } : x)) });

  return (
    <fieldset disabled={readOnly} className="space-y-6">
      <Problems validation={validation} dirty={dirty} />
      {test && (
        <div className="rounded-[var(--radius-inner)] border border-[var(--border-subtle)] p-3">
          <div className="mb-2 text-[13px] font-medium">Last test {test.ok ? "passed" : "failed"}</div>
          <ul className="space-y-1 text-[12.5px]">
            {test.checks.map((c) => (
              <li key={c.check} className="flex gap-1.5">
                {c.ok ? <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[var(--ok)]" /> : <XCircle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[var(--heat-2)]" />}
                <span>
                  {c.check}
                  {c.detail && <span className="text-[var(--text-muted)]"> · {c.detail}</span>}
                </span>
              </li>
            ))}
          </ul>
        </div>
      )}

      <section className="grid gap-4 sm:grid-cols-2">
        <Field label="Name">
          <Input value={editor.name} onChange={(e) => patch({ name: e.target.value })} />
        </Field>
        <Field label="Type">
          <Select value={editor.category} onChange={(e) => patch({ category: e.target.value })}>
            {Object.entries(CATEGORY_LABEL)
              .filter(([k]) => readOnly || !["llm_api", "mcp_endpoint"].includes(k))
              .map(([k, v]) => (
                <option key={k} value={k}>
                  {v}
                </option>
              ))}
          </Select>
        </Field>
        <Field label="Path prefix" hint="Lures live under this path; their name is appended.">
          <Input value={editor.endpoint_prefix} onChange={(e) => patch({ endpoint_prefix: e.target.value })} className="font-mono" />
        </Field>
        <Field label="ATT&CK techniques" hint="Comma separated, e.g. T1078, T1552.001">
          <Input value={editor.mitre} onChange={(e) => patch({ mitre: e.target.value })} className="font-mono" />
        </Field>
        <div className="sm:col-span-2">
          <Field label="Description" hint="What it imitates and what it should catch.">
            <Textarea rows={2} value={editor.description} onChange={(e) => patch({ description: e.target.value })} />
          </Field>
        </div>
        <Field label="Tags" hint="Comma separated.">
          <Input value={editor.tags} onChange={(e) => patch({ tags: e.target.value })} />
        </Field>
      </section>

      <section>
        <div className="mb-2 flex items-center justify-between">
          <div>
            <h3 className="text-[13.5px] font-semibold">Parameters</h3>
            <p className="text-[12.5px] text-[var(--text-muted)]">
              Values set per lure, used in routes as <code className="font-mono">{"{{key}}"}</code>. Escaped automatically.
            </p>
          </div>
          {!readOnly && (
            <Button
              size="sm"
              variant="secondary"
              onClick={() => patch({ parameters: [...params, { key: `param_${params.length + 1}`, label: "", default: "", max_length: 120 }] })}
            >
              <Plus className="h-3.5 w-3.5" /> Add
            </Button>
          )}
        </div>
        {params.length === 0 ? (
          <p className="text-[12.5px] text-[var(--text-muted)]">No parameters: every lure from this template serves the same content.</p>
        ) : (
          <div className="space-y-2">
            {params.map((p, i) => (
              <div key={i} className="grid grid-cols-[1fr_1fr_1.4fr_70px_auto] items-center gap-2">
                <Input aria-label="Key" value={p.key} onChange={(e) => setParam(i, { key: e.target.value })} className="font-mono" placeholder="key" />
                <Input aria-label="Label" value={p.label} onChange={(e) => setParam(i, { label: e.target.value })} placeholder="Label" />
                <Input aria-label="Default" value={p.default} onChange={(e) => setParam(i, { default: e.target.value })} placeholder="Default value" />
                <Input
                  aria-label="Max length"
                  type="number"
                  min={1}
                  max={500}
                  value={p.max_length}
                  onChange={(e) => setParam(i, { max_length: Number(e.target.value) })}
                />
                {!readOnly ? (
                  <Button size="sm" variant="ghost" aria-label={`Remove ${p.key}`} onClick={() => patch({ parameters: params.filter((_, j) => j !== i) })}>
                    <Trash2 className="h-3.5 w-3.5" />
                  </Button>
                ) : (
                  <span />
                )}
              </div>
            ))}
          </div>
        )}
      </section>

      <section>
        <div className="mb-2 flex items-center justify-between">
          <div>
            <h3 className="text-[13.5px] font-semibold">Routes</h3>
            <p className="text-[12.5px] text-[var(--text-muted)]">Static responses, and the event each one raises when touched.</p>
          </div>
          {!readOnly && (
            <Button
              size="sm"
              variant="secondary"
              onClick={() => {
                const r = { id: nextId(), path: `/new-${editor.routes.length + 1}`, status: 200, content_type: "application/json", event: "reconnaissance", body: "{}" };
                patch({ routes: [...editor.routes, r] });
                setOpenRoute(r.id);
              }}
            >
              <Plus className="h-3.5 w-3.5" /> Add route
            </Button>
          )}
        </div>
        <div className="divide-y divide-[var(--border-subtle)] rounded-[var(--radius-inner)] border border-[var(--border-subtle)]">
          {editor.routes.map((r) => {
            const isOpen = readOnly || openRoute === r.id;
            return (
              <div key={r.id}>
                <button
                  type="button"
                  onClick={() => setOpenRoute(isOpen ? null : r.id)}
                  className="flex w-full cursor-pointer items-center gap-3 px-3 py-2 text-left text-[13px] hover:bg-[var(--bg-elevated)]/40"
                  aria-expanded={isOpen}
                >
                  <span className="tabular w-9 text-[var(--text-muted)]">{r.status}</span>
                  <span className="flex-1 truncate font-mono">{editor.endpoint_prefix + (r.path === "/" ? "" : r.path)}</span>
                  <span className="text-[12px] text-[var(--text-muted)]">{EVENTS.find((e) => e.id === r.event)?.label ?? r.event}</span>
                </button>
                {isOpen && (
                  <div className="space-y-3 border-t border-[var(--border-subtle)] bg-[var(--bg-canvas)] p-3">
                    <div className="grid gap-2 sm:grid-cols-[1.6fr_80px_1.2fr_1.4fr]">
                      <Field label="Path">
                        <Input value={r.path} onChange={(e) => patchRoute(r.id, { path: e.target.value })} className="font-mono" />
                      </Field>
                      <Field label="Status">
                        <Input type="number" value={r.status} onChange={(e) => patchRoute(r.id, { status: Number(e.target.value) })} />
                      </Field>
                      <Field label="Content type">
                        <Select value={r.content_type} onChange={(e) => patchRoute(r.id, { content_type: e.target.value })}>
                          {CONTENT_TYPES.map((c) => (
                            <option key={c}>{c}</option>
                          ))}
                        </Select>
                      </Field>
                      <Field label="Raises">
                        <Select value={r.event} onChange={(e) => patchRoute(r.id, { event: e.target.value })}>
                          {EVENTS.map((e) => (
                            <option key={e.id} value={e.id}>
                              {e.label}
                            </option>
                          ))}
                        </Select>
                      </Field>
                    </div>
                    <Field label="Body">
                      <Textarea
                        rows={Math.min(14, Math.max(4, r.body.split("\n").length + 1))}
                        value={r.body}
                        onChange={(e) => patchRoute(r.id, { body: e.target.value })}
                        className="font-mono text-[12.5px]"
                        spellCheck={false}
                      />
                    </Field>
                    {!readOnly && editor.routes.length > 1 && (
                      <Button size="sm" variant="ghost" onClick={() => patch({ routes: editor.routes.filter((x) => x.id !== r.id) })}>
                        <Trash2 className="h-3.5 w-3.5" /> Remove route
                      </Button>
                    )}
                  </div>
                )}
              </div>
            );
          })}
        </div>
      </section>

      {!readOnly && (
        <Field label="Change note" hint="Shown in the version history.">
          <Input value={note} onChange={(e) => setNote(e.target.value)} placeholder="Added an export route" maxLength={300} />
        </Field>
      )}
      <p className="text-[12px] text-[var(--text-muted)]">
        Every lure runs in the isolated runtime with no outbound network, a read-only filesystem and no privileges. Templates cannot hold real
        secrets, scripts or links to real third parties.
      </p>
    </fieldset>
  );
}

function PreviewTab({ manifest }: { manifest: TemplateManifest }) {
  const paths = Object.keys(manifest.routes);
  const [route, setRoute] = useState(paths[0] ?? "/");
  const [values, setValues] = useState<Record<string, string>>({});
  const body = JSON.stringify({ manifest, route, params: Object.keys(values).length ? values : null });
  const q = useQuery({
    queryKey: ["studio-preview", body],
    queryFn: () =>
      apiFetch<{ ok: boolean; errors: string[]; status?: number; content_type?: string; event?: string; body?: unknown }>("/mirage/studio/preview", {
        method: "POST",
        body,
      }),
    staleTime: Infinity,
  });
  const r = q.data;
  return (
    <div className="space-y-4">
      <p className="text-[12.5px] text-[var(--text-muted)]">Exactly what the runtime would serve. Nothing is deployed or contacted.</p>
      <div className="grid gap-3 sm:grid-cols-2">
        <Field label="Route">
          <Select value={route} onChange={(e) => setRoute(e.target.value)}>
            {paths.map((p) => (
              <option key={p} value={p}>
                {manifest.endpoint_prefix + (p === "/" ? "" : p)}
              </option>
            ))}
          </Select>
        </Field>
        {manifest.parameters.map((p) => (
          <Field key={p.key} label={p.label || p.key}>
            <Input value={values[p.key] ?? p.default} onChange={(e) => setValues({ ...values, [p.key]: e.target.value })} />
          </Field>
        ))}
      </div>
      {q.isLoading ? (
        <Skeleton className="h-40" />
      ) : r && !r.ok ? (
        <Problems validation={{ ok: false, errors: r.errors, warnings: [] }} dirty={false} />
      ) : r ? (
        <div className="overflow-hidden rounded-[var(--radius-inner)] border border-[var(--border-subtle)]">
          <div className="flex flex-wrap items-center gap-3 border-b border-[var(--border-subtle)] bg-[var(--bg-elevated)] px-3 py-2 text-[12.5px]">
            <span className="tabular font-semibold">{r.status}</span>
            <span className="font-mono text-[var(--text-muted)]">{r.content_type}</span>
            <span className="ml-auto text-[var(--text-muted)]">raises {EVENTS.find((e) => e.id === r.event)?.label ?? r.event}</span>
          </div>
          <pre className="max-h-[420px] overflow-auto bg-[var(--bg-canvas)] p-3 font-mono text-[12px] whitespace-pre-wrap">
            {typeof r.body === "string" ? r.body : JSON.stringify(r.body, null, 2)}
          </pre>
        </div>
      ) : null}
    </div>
  );
}

function VersionsTab({ detail, onRestore }: { detail: StudioDetail; onRestore: (v: number) => void }) {
  const diff = detail.diff;
  return (
    <div className="space-y-4">
      {diff && (
        <div className="rounded-[var(--radius-inner)] border border-[var(--border-subtle)] p-3 text-[12.5px]">
          <div className="mb-1 text-[13px] font-medium">
            Draft v{detail.draft?.version} compared with published v{detail.published_version}
          </div>
          {diff.fields.length + diff.added_routes.length + diff.removed_routes.length + diff.changed_routes.length === 0 ? (
            <p className="text-[var(--text-muted)]">No differences.</p>
          ) : (
            <ul className="space-y-0.5">
              {diff.fields.length > 0 && <li>Changed: {diff.fields.join(", ")}</li>}
              {diff.added_routes.length > 0 && <li className="text-[var(--ok)]">Added routes: {diff.added_routes.join(", ")}</li>}
              {diff.removed_routes.length > 0 && <li className="text-[var(--heat-2)]">Removed routes: {diff.removed_routes.join(", ")}</li>}
              {diff.changed_routes.length > 0 && <li>Changed routes: {diff.changed_routes.join(", ")}</li>}
            </ul>
          )}
        </div>
      )}
      <ul className="divide-y divide-[var(--border-subtle)] rounded-[var(--radius-inner)] border border-[var(--border-subtle)]">
        {detail.versions.map((v) => (
          <li key={v.version} className="flex flex-wrap items-center gap-3 px-3 py-2.5 text-[13px]">
            <History className="h-3.5 w-3.5 text-[var(--text-muted)]" />
            <span className="tabular w-8 font-medium">v{v.version}</span>
            <Badge variant={v.state === "published" ? "success" : v.state === "draft" ? "warning" : "neutral"} className="capitalize">
              {v.state}
            </Badge>
            {v.state === "draft" && (v.test_ok ? <Badge variant="success">Test passed</Badge> : v.tested ? <Badge variant="critical">Test failed</Badge> : <Badge>Not tested</Badge>)}
            <span className="min-w-0 flex-1 truncate text-[var(--text-muted)]">{v.change_note || "No note"}</span>
            <span className="text-[12px] text-[var(--text-muted)]" title={formatDateTime(v.published_at ?? v.created_at)}>
              {v.published_at ? `published ${timeAgo(v.published_at)}` : `saved ${timeAgo(v.created_at)}`}
            </span>
            {v.state !== "draft" && (
              <Button size="sm" variant="ghost" onClick={() => onRestore(v.version)} title="Open a new draft with this version's content">
                <Undo2 className="h-3.5 w-3.5" /> Restore
              </Button>
            )}
          </li>
        ))}
      </ul>
      <p className={cn("text-[12px] text-[var(--text-muted)]")}>
        Publishing never changes running lures. Each lure keeps the version it was made from until you upgrade it from the Lures tab.
      </p>
    </div>
  );
}

