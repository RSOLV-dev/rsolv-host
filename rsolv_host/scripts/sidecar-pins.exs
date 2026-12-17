# The sidecar pins, one line per image (RFC-151 D2; read by sidecar-mirror.yml):
#   <kind> <major> <arch> docker.io/library/<kind>@<digest> <mirror>@<digest>
# Run from rsolv_core: mix run --no-start ../rsolv_host/scripts/sidecar-pins.exs
for kind <- ["postgres"], major <- RsolvCore.Sidecars.majors(kind) do
  {:ok, e} = RsolvCore.Sidecars.fetch(kind, major)

  for {arch, d} <- Enum.sort(e.digests),
      do: IO.puts("#{kind} #{major} #{arch} docker.io/library/#{kind}@#{d} #{e.image}@#{d}")
end
