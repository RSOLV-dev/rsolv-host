import Config

config :rsolv_host,
  run_cli: config_env() == :prod,
  api_url: "https://api.rsolv.ai.",
  oidc_audience: "https://api.rsolv.dev",
  proxy_image:
    "ubuntu/squid:latest@sha256:6a097f68bae708cedbabd6188d68c7e2e7a38cedd05a176e1cc0ba29e3bbe029",
  # sandbox-v0.3.0 (rsolv-action afd31c07), written by rsolv-action scripts/pin-sandbox.sh
  # after its provenance verified. Sandbox.start/1 refuses an all-zero digest.
  sandbox_image:
    "ghcr.io/rsolv-dev/rsolv-sandbox@sha256:7b52f4dab6d595fe1c2da22307fcd98a486d8b2dea14b19bcdab42adb26c7675"

import_config "#{config_env()}.exs"
