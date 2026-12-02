// DECOYNTRA deception activity report. Data comes from data.json, built by app/services/reports.py
// (the same JSON the API returns), so PDF and API always agree. Fonts are Typst's bundled ones.
#let d = json("data.json")
#let ink = rgb("#141821")
#let muted = rgb("#5c6475")
#let rule = rgb("#d9dce3")
#let heat = rgb("#b4321e")
#let ok = rgb("#1f7a52")
#let mono(x) = text(font: "DejaVu Sans Mono", size: 0.92em, x)
#let day(s) = if s == none { "—" } else { s.slice(0, 10) }
#let num(x) = mono(str(x))
#let plural(n, one, many) = if n == 1 { one } else { many }

#set document(title: d.report.title + " — " + d.report.tenant)
#set text(font: "Libertinus Serif", size: 10.5pt, fill: ink, lang: "en")
#set par(justify: false, leading: 0.62em)
#set page(
  paper: "a4",
  margin: (x: 20mm, top: 24mm, bottom: 20mm),
  header: context {
    if counter(page).get().first() > 1 [
      #set text(size: 8.5pt, fill: muted)
      #d.report.tenant #h(1fr) #d.report.title, #day(d.report.start) to #day(d.report.end)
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

// ------------------------------------------------------------------------------------------------ cover band
#block(width: 100%, inset: (bottom: 10pt), stroke: (bottom: 1.2pt + ink))[
  #text(size: 9pt, fill: muted, tracking: 0.04em)[DECOYNTRA]
  #v(2pt)
  #text(size: 22pt, weight: "bold")[#d.report.title]
  #v(2pt)
  #text(size: 11pt)[#d.report.tenant] #h(8pt) #text(fill: muted)[#day(d.report.start) to #day(d.report.end), #d.report.period_days days]
]

#let hl = d.headline
#let stat(value, label, color: ink) = block(width: 100%, inset: (y: 6pt))[
  #text(size: 20pt, fill: color, mono(str(value))) \
  #text(size: 8.5pt, fill: muted, label)
]
#grid(columns: (1fr,) * 5, gutter: 10pt,
  stat(hl.detections, "detections"),
  stat(hl.critical, "critical", color: if hl.critical > 0 { heat } else { ink }),
  stat(hl.agent_sessions, "sessions with agent fingerprints"),
  stat(hl.sessions, "adversary sessions"),
  stat(str(hl.time_burned_s) + " s", "adversary time burned", color: ok),
)

#v(4pt)
#{
  let fw = d.frameworks.map(f => f.name)
  let ht = d.honeytokens.triggered_in_period
  [In the last #d.report.period_days days the deception fabric recorded #hl.events interactions from #hl.sessions sessions and raised #hl.detections detections, #hl.critical of them critical. ]
  if fw.len() > 0 [Offensive tooling was attributed to #fw.join(", ", last: " and "). ]
  if d.cost.engaged_sessions > 0 [Counter-agent tactics engaged #d.cost.engaged_sessions sessions and cost them #d.cost.time_burned_s seconds of work on synthetic content. ]
  if ht > 0 [#text(fill: heat)[#ht planted #plural(ht, "honeytoken was", "honeytokens were") used]: #plural(ht, "the place that held it", "the places that held them") should be treated as exposed. ]
}

= Detections
#grid(columns: (1fr, 1fr), gutter: 18pt,
  [
    == By severity
    #let total = calc.max(1, d.severity.values().sum())
    #for (k, color) in (("critical", heat), ("high", rgb("#d0642a")), ("medium", rgb("#c99a2e")), ("low", muted)) [
      #grid(columns: (52pt, 1fr, 30pt), align: (left, horizon, right), gutter: 6pt,
        text(size: 9.5pt, k),
        box(width: 100%, height: 7pt, fill: rule, box(width: d.severity.at(k) / total * 100%, height: 7pt, fill: color)),
        num(d.severity.at(k)))
    ]
  ],
  [
    == Attributed tooling
    #if d.frameworks.len() == 0 [#text(fill: muted)[No framework-exclusive evidence in this period.]] else {
      table(columns: (1fr, auto), stroke: none, inset: (x: 0pt, y: 3pt), align: (left, right),
        ..d.frameworks.map(f => (f.name, num(f.detections))).flatten())
    }
    == Session behaviour
    #if d.behaviour.len() == 0 [#text(fill: muted)[No profiled sessions.]] else {
      table(columns: (1fr, auto), stroke: none, inset: (x: 0pt, y: 3pt), align: (left, right),
        ..d.behaviour.pairs().map(((k, v)) => (k.replace("_", " "), num(v))).flatten())
    }
  ],
)

== Highest-risk detections
#if d.top_detections.len() == 0 [#text(fill: muted)[None in this period.]] else {
  set text(size: 9pt)
  table(
    columns: (auto, auto, 1fr, auto, auto), stroke: (x, y) => if y == 0 { (bottom: 0.6pt + ink) } else { (bottom: 0.3pt + rule) },
    inset: (x: 4pt, y: 4pt), align: (left, left, left, left, right),
    table.header[*Date*][*Rule*][*Detection*][*Lure*][*Risk*],
    ..d.top_detections.map(t => (day(t.time), mono(t.rule), t.title, t.lure, num(t.risk))).flatten(),
  )
}

= Cost imposed and adaptation
#grid(columns: (1fr, 1fr), gutter: 18pt,
  [
    == Counter-agent cost
    #table(columns: (1fr, auto), stroke: none, inset: (x: 0pt, y: 3pt), align: (left, right),
      [Sessions engaged], num(d.cost.engaged_sessions),
      [Adversary time burned], num(str(d.cost.time_burned_s) + " s"),
      [Maze pages served], num(d.cost.maze_pages),
      [Canaries issued], num(d.cost.canaries_issued),
      [Canary reuses (sessions linked)], num(d.cost.canary_reuses))
  ],
  [
    == Adaptive deception
    #table(columns: (1fr, auto), stroke: none, inset: (x: 0pt, y: 3pt), align: (left, right),
      [Adaptations applied], num(d.adaptations.applied),
      ..d.adaptations.by_verdict.pairs().map(((k, v)) => ([#h(8pt) #k.replace("_", " ")], num(v))).flatten(),
      [Autopilot decisions], num(d.adaptations.autopilot.values().sum(default: 0)))
  ],
)

== Honeytokens
#{
  let t = d.honeytokens
  [#t.active of #t.total #plural(t.total, "honeytoken", "honeytokens") active; #t.triggered_in_period used in this period.]
  if t.triggered.len() > 0 {
    set text(size: 9pt)
    table(columns: (1fr, auto, 1fr, auto), stroke: (x, y) => if y == 0 { (bottom: 0.6pt + ink) } else { (bottom: 0.3pt + rule) },
      inset: (x: 4pt, y: 4pt),
      table.header[*Honeytoken*][*Kind*][*Planted in*][*Last used*],
      ..t.triggered.map(x => (x.label, x.kind.replace("_", " "), x.planted_in, day(x.last_used))).flatten())
  }
}

== Fabric
#{
  let f = d.fabric
  [Lures: #f.lures.pairs().map(((k, v)) => str(v) + " " + k).join(", ", default: "none"). ]
  if f.coverage != none [Risk covered by deception: #num(str(f.coverage.before_pct) + "%") of #f.coverage.assets inventoried assets (#f.coverage.exposed exposed). ]
  [Sensors: #f.sensors.active of #f.sensors.enrolled enrolled #plural(f.sensors.enrolled, "sensor", "sensors") active, #f.sensors.rejected_events #plural(f.sensors.rejected_events, "event", "events") rejected.]
}

= Framework mapping
#text(size: 9pt, fill: muted)[Evidence the deception fabric produced for these outcomes in the period. It supports an assessment; it is not a compliance attestation.]

== MITRE ATT&CK techniques observed
#if d.attack.len() == 0 [#text(fill: muted)[None in this period.]] else {
  set text(size: 9pt)
  table(columns: (auto, 1fr, auto, auto), stroke: (x, y) => if y == 0 { (bottom: 0.6pt + ink) } else { (bottom: 0.3pt + rule) },
    inset: (x: 4pt, y: 4pt), align: (left, left, left, right),
    table.header[*ID*][*Technique*][*Tactic*][*Detections*],
    ..d.attack.map(t => (mono(t.id), t.name, t.tactic, num(t.detections))).flatten())
}

#let mapping(rows) = {
  set text(size: 9pt)
  table(columns: (auto, auto, 1fr, auto), stroke: (x, y) => if y == 0 { (bottom: 0.6pt + ink) } else { (bottom: 0.3pt + rule) },
    inset: (x: 4pt, y: 4pt),
    table.header[*ID*][*Outcome*][*Evidence*][*Status*],
    ..rows.map(r => (mono(r.id), r.name, r.evidence,
      if r.supported { text(fill: ok)[Supported] } else { text(fill: muted)[No evidence] })).flatten())
}
== NIST CSF 2.0
#mapping(d.frameworks_mapping.nist_csf_2)
== ISO/IEC 27001:2022 Annex A
#mapping(d.frameworks_mapping.iso_27001_2022)
