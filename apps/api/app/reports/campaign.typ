// DECOYNTRA campaign report. Data comes from data.json, built by app/services/campaigns.py (the same JSON the API
// returns), so PDF and API always agree. Fonts are Typst's bundled ones.
#let d = json("data.json")
#let c = d.campaign
#let ink = rgb("#141821")
#let muted = rgb("#5c6475")
#let rule = rgb("#d9dce3")
#let heat = rgb("#b4321e")
#let ok = rgb("#1f7a52")
#let mono(x) = text(font: "DejaVu Sans Mono", size: 0.92em, x)
#let day(s) = if s == none { "—" } else { s.slice(0, 10) }
#let num(x) = mono(str(x))
#let plural(n, one, many) = if n == 1 { one } else { many }
#let opt(x, suffix: "") = if x == none { text(fill: muted)[unknown] } else { mono(str(x) + suffix) }
#let title = if d.report.final { "Campaign final report" } else { "Campaign report (in progress)" }

#set document(title: title + " — " + c.name)
#set text(font: "Libertinus Serif", size: 10.5pt, fill: ink, lang: "en")
#set par(justify: false, leading: 0.62em)
#set page(
  paper: "a4",
  margin: (x: 20mm, top: 24mm, bottom: 20mm),
  header: context {
    if counter(page).get().first() > 1 [
      #set text(size: 8.5pt, fill: muted)
      #d.tenant #h(1fr) #c.name, #day(d.report.start) to #day(d.report.end)
      #v(-4pt) #line(length: 100%, stroke: 0.4pt + rule)
    ]
  },
  footer: context [
    #set text(size: 8pt, fill: muted)
    DECOYNTRA #mono(d.report.version), generated #day(d.report.generated_at)
    #h(1fr) #counter(page).display("1 of 1", both: true)
  ],
)
#show heading.where(level: 1): it => block(above: 1.6em, below: 0.7em)[
  #set text(size: 13pt, weight: "bold")
  #it.body
  #v(-6pt) #line(length: 100%, stroke: 0.6pt + ink)
]
#show heading.where(level: 2): it => block(above: 1.1em, below: 0.5em, text(size: 10.5pt, weight: "bold", it.body))
#let table-lines = (x, y) => if y == 0 { (bottom: 0.6pt + ink) } else { (bottom: 0.3pt + rule) }

#block(width: 100%, inset: (bottom: 10pt), stroke: (bottom: 1.2pt + ink))[
  #text(size: 9pt, fill: muted, tracking: 0.04em)[DECOYNTRA · #title]
  #v(2pt)
  #text(size: 22pt, weight: "bold")[#c.name]
  #v(2pt)
  #text(size: 11pt)[#d.tenant] #h(8pt) #text(fill: muted)[#day(d.report.start) to #day(d.report.end), status #c.status]
]

== Objective
#c.objective
#if c.owner != "" [ \ #text(fill: muted)[Owner: #c.owner]]

#let hl = d.headline
#let stat(value, label, color: ink) = block(width: 100%, inset: (y: 6pt))[
  #text(size: 20pt, fill: color, value) \
  #text(size: 8.5pt, fill: muted, label)
]
#grid(columns: (1fr,) * 5, gutter: 10pt,
  stat(num(hl.lures), "lures (" + str(hl.live_lures) + " live)"),
  stat(num(hl.sessions), "adversary sessions"),
  stat(num(hl.detections), "detections"),
  stat(num(hl.high_confidence), "high confidence"),
  stat(if hl.time_to_first_detection_hours == none { text(fill: muted)[—] } else { mono(str(hl.time_to_first_detection_hours) + " h") },
    "to first detection", color: ok),
)

= Success criteria
#if d.criteria.len() == 0 [#text(fill: muted)[No success criteria were set for this campaign.]] else {
  set text(size: 9.5pt)
  table(columns: (1fr, auto, auto, auto), stroke: table-lines, inset: (x: 4pt, y: 4pt), align: (left, right, right, left),
    table.header[*Criterion*][*Target*][*Observed*][*Result*],
    ..d.criteria.map(k => (
      k.label,
      mono((if k.direction == "min" { "≥ " } else { "≤ " }) + str(k.target) + " " + k.unit),
      opt(k.observed, suffix: " " + k.unit),
      if k.status == "met" { text(fill: ok)[Met] } else if k.status == "not_met" { text(fill: heat)[Not met] } else if k.status == "pending" { text(fill: muted)[Not yet] } else { text(fill: muted)[Unknown] },
    )).flatten())
}

= Detections and signals
#grid(columns: (1fr, 1fr), gutter: 18pt,
  [
    == By severity
    #let total = calc.max(1, d.detections.by_severity.values().sum())
    #for (k, color) in (("critical", heat), ("high", rgb("#d0642a")), ("medium", rgb("#c99a2e")), ("low", muted)) [
      #grid(columns: (52pt, 1fr, 30pt), align: (left, horizon, right), gutter: 6pt,
        text(size: 9.5pt, k),
        box(width: 100%, height: 7pt, fill: rule, box(width: d.detections.by_severity.at(k) / total * 100%, height: 7pt, fill: color)),
        num(d.detections.by_severity.at(k)))
    ]
    == Triage
    #table(columns: (1fr, auto), stroke: none, inset: (x: 0pt, y: 3pt), align: (left, right),
      [Detections triaged], num(d.detections.triaged),
      [Marked false positive], num(d.detections.false_positives),
      [False-positive rate], opt(d.detections.false_positive_rate_pct, suffix: "%"))
  ],
  [
    == Rules that fired
    #if d.signals.rules.len() == 0 [#text(fill: muted)[None.]] else {
      set text(size: 9pt)
      table(columns: (auto, 1fr, auto), column-gutter: 8pt, stroke: none, inset: (x: 0pt, y: 3pt), align: (left, left, right),
        ..d.signals.rules.map(r => (mono(r.rule_id), r.title, num(r.count))).flatten())
    }
    == ATT&CK techniques
    #if d.signals.techniques.len() == 0 [#text(fill: muted)[None.]] else {
      d.signals.techniques.map(t => mono(t.technique_id) + text(fill: muted)[ ×#t.count]).join(", ")
    }
  ],
)

= Correlation and coverage
#table(columns: (1fr, auto), stroke: none, inset: (x: 0pt, y: 3pt), align: (left, right),
  [Sessions that touched more than one lure], num(d.correlation.sessions_on_multiple_lures),
  [Sessions that reused a bait issued by a lure], num(d.correlation.sessions_reusing_bait),
  [Sessions engaged by counter-agent tactics], num(d.correlation.sessions_engaged_by_counter_agent))
#if d.coverage.scope_zones.len() > 0 [
  Scope zones covered: #d.coverage.covered_zones.len() of #d.coverage.scope_zones.len().
  #if d.coverage.missing_zones.len() > 0 [#text(fill: heat)[Not covered: #d.coverage.missing_zones.join(", ").]]
]

== Lures
#{
  set text(size: 9pt)
  table(columns: (1fr, auto, auto, auto), stroke: table-lines, inset: (x: 4pt, y: 4pt), align: (left, left, left, right),
    table.header[*Lure*][*Zone*][*State*][*Sessions*],
    ..d.lures.map(l => (l.name, l.zone, l.state, num(l.sessions))).flatten())
}

= Limitations
#for l in d.limitations [- #l]
#if c.closing_note != "" [
  == Closing note
  #c.closing_note
]
