# Premium GARUD-AI UI/UX Design System

## Original visual direction
**Brand concept:** abstract Garuda wing wrapping a secure hexagonal eye; not based on government emblems or trademarked marks. App icon combines sharp wing/iris silhouette, favicon simplified iris. Headline: *Evidence over assumptions*. Deep navy/charcoal base (`#080E1D`,`#101B31`), cobalt (`#2563EB`) active, cyan (`#22D3EE`) evidence, amber (`#F59E0B`) uncertain, red (`#EF4444`) actual high severity, mint (`#10B981`) verified health; semantic tokens in Tailwind CSS variables. Type: Inter/Geist-like licensed sans; monospaced numerics for hashes, times and JSON snippets. Curved cards, careful spacing, modest gradient glow only for hero. WCAG AA contrast for essential data.

## Navigation
Public landing → sign in/register → investigator shell: Overview / New Investigation / Cases / Compare / Threat Memory / Campaigns / Reports / Settings. Investigation-specific tabs: Summary, Static, Runtime, Digital Twin, IOC Map, DNA/Similar, AI Findings, Evidence/Custody, Differential, Coverage, Report. Authenticated deep links preserve case context.

## UI behavior rules
- Every badge states observed/static/inferred/unknown. Risk and confidence visually distinct.
- Live jobs show stage statuses from SSE with polling fallback; never animate a completion that backend did not confirm.
- React Flow for UI transitions, Cytoscape for campaign/IOC networks, Recharts for metrics; large graphs cluster/downsample with list/table accessibility fallback.
- Dark by default, optional light theme where feasible; reduced-motion, keyboard commands, visible focus rings, tooltips available on focus, skeleton placeholders, toast errors with retry, safe destructive dialogs.
- No decorative infinite particle motion inside investigation workspace. Microinteractions on upload, successful evidence verification, stage transitions, filter changes and report-ready feedback only.
- Loading/empty/error/unauthorized/unsupported states designed before happy-path final polish.

## Reusable components
`CaseHeader`, `StatusTimeline`, `SeverityPill`, `ObservationKindTag`, `ConfidenceMeter`, `EvidenceDrawer`, `HashField`, `FindingTable`, `IOCExplorer`, `GraphLegend`, `ChainOfCustodyPanel`, `DiffView`, `CoverageMatrix`, `ReportPreview`, `UploadDropzone`, `ProgressStepper`, `Toast`, `AuthGuard`, `SessionExpiryModal`.

## Global quality gates
Responsive: mobile ≥360px, tablet 768px, desktop ≥1280px; no vital result hidden by hover; keyboard navigable; axe automated accessibility scans and keyboard manual check; target Core Web Vitals on fixture datasets, virtualized large tables and memoized graph transforms.
