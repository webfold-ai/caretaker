;; sang-codspeed dashboard invariants — what the dashboarding ecosystem
;; collapses to under the Sanguine framework.
;;
;; Perses (CNCF, Go, 8,193 files) + Grafana (TypeScript, 21,889 files)
;; + Jsonnet (Google, 4,126 files) + Grafonnet (Jsonnet lib, 4,161 files)
;; = 38,369 files merged → one .seed (170MB) → one .s form.
;;
;; The dashboard is ONE operation — render data as visual elements —
;; at THREE faces:

;; 1. DATA SOURCE (B/U) — where the numbers come from
;;    Grafana's datasources, Perses's datasources → sang db
;;    ALL data sources resolve to sang db at the persistence cut.
;;    The query language (SQL, PromQL, etc.) is α (Axiom XX).
(define-datasource
  (lambda (query)
    (fromTerm query (applicative sang-db-pg))))

;; 2. DASHBOARD DEFINITION (NB) — the layout/codebook of panels
;;    Grafana's JSON dashboard model → Jsonnet/Grafonnet JSON
;;    Perses's YAML dashboard model → Jsonnet/Grafonnet JSON
;;    A dashboard IS a Jsonnet value — the NB codebook of visual elements.
;;    jsonnet eval produces the concrete panels.
(define-dashboard
  (lambda (jsonnet-lib panels)
    (jsonnet-eval (import jsonnet-lib) panels)))

;; 3. KIOSK RENDERER (B) — the embedded viewer
;;    Rather than running Grafana server + Perses server (two processes),
;;    a SINGLE bundled binary that:
;;    - embeds the dashboard renderer (Perses React UI + Grafana plugins)
;;    - speaks sang db directly (no separate datasource server)
;;    - renders full-screen or embedded (the kiosk mode)
;;    This is the throne — a self-contained viewer with no service dependencies.
(define-kiosk
  (lambda (dashboard-json)
    (bundle (perses-renderer grafana-plugins sang-db-client)
      (render-fullscreen dashboard-json))))

;; The merged invariant:
;;   Dashboard = datasource → define → render
;;   sanged as: sang db | jsonnet eval | kiosk binary
;;   no Grafana server, no Perses server, no datasource proxies
;;   one bundled binary that is the entire dashboard stack

;; Seed summary (all six):
;;   perses.seed     8,193 files · 808MB  (Go backend + React UI)
;;   grafana.seed   21,889 files · 244MB  (TypeScript core + plugins)
;;   jsonnet.seed    4,126 files ·  81MB  (C++ templating engine)
;;   grafonnet.seed  4,161 files ·  32MB  (Grafana Jsonnet lib)
;;   ─────────────────────────────────────────
;;   merged.seed    38,369 files · 170MB  (source-only, lossless)
