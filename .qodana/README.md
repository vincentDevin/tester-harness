# Qodana baseline

`baseline.sarif.json` is the reviewed baseline for the advisory Qodana Go job
(`qodana.yaml`, image pinned in `.gitlab-ci.yml`). Qodana compares each run
against it so only new findings surface; the job stays advisory
(`allow_failure: true`) until the baseline is clean.

The baseline starts empty because Qodana for Go is licensed through
`QODANA_TOKEN`. To refresh it from a clean `main` run:

1. Run Qodana (locally with `QODANA_TOKEN` in the environment, or from GitLab)
   on `main` with the committed config:
   `qodana scan --config qodana.yaml --results-dir qodana-results`
2. Review the findings in `qodana-results/qodana.sarif.json` (or in GoLand's
   **Tools → Qodana** report).
3. Copy that SARIF file over `.qodana/baseline.sarif.json`, commit it with the
   job change, and keep new findings out of the baseline.
