# Corrective CLI discovery R2

Credential-free public-runner diagnostics for glab, Colab, Kaggle, and gcloud.
No account operations or credentials. Existing installed glab or Ubuntu indexed
package only; Colab 0.8.0 and Kaggle 2.2.5 top-level package pins. If and only if
Kaggle help fails with the known missing-six import diagnostic, install six
1.17.0 and rerun. Raw error bodies are never retained; statuses are conservative
categories. Public dependency fetches and CLI help do not prove network
isolation, account authority, production supply-chain integrity or functional
CLI parity. An unavailable CLI is recorded as a blocker, not a pass.
Sources: https://pypi.org/project/google-colab-cli/ ; https://pypi.org/project/kaggle/ ;
https://github.com/Kaggle/kaggle-cli/blob/main/CHANGELOG.md .
Colab real credential use remains prohibited pending exact published code
security review and secret-log regression qualification.
