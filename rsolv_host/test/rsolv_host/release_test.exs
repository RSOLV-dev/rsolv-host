defmodule RsolvHost.ReleaseTest do
  use ExUnit.Case, async: true

  import Bitwise

  alias RsolvHost.Release

  @moduletag :tmp_dir

  defp setup_erts(tmp_dir, lock_hashes) do
    tarballs =
      for {name, bytes} <- [linux_x86_64: "x86 erts", linux_aarch64: "arm erts"], into: %{} do
        path = Path.join(tmp_dir, "#{name}.tar.gz")
        File.write!(path, bytes)
        {name, path}
      end

    hashes = %{
      linux_x86_64: sha256("x86 erts"),
      linux_aarch64: sha256("arm erts")
    }

    lock = %{
      "otp" => "29.0.4",
      "targets" => %{
        "linux_x86_64" => %{
          "cpu" => "x86_64",
          "sha256" => lock_hashes[:linux_x86_64] || hashes.linux_x86_64
        },
        "linux_aarch64" => %{
          "cpu" => "aarch64",
          "sha256" => lock_hashes[:linux_aarch64] || hashes.linux_aarch64
        }
      }
    }

    lock_path = Path.join(tmp_dir, "erts.lock")
    File.write!(lock_path, JSON.encode!(lock))
    {tarballs, lock_path}
  end

  defp release(tarballs) do
    targets =
      for {name, path} <- tarballs,
          do: {name, [os: :linux, cpu: :x86_64, custom_erts: path]}

    struct(Mix.Release, name: :rsolv_host, options: [burrito: [targets: targets]])
  end

  defp sha256(bytes), do: :sha256 |> :crypto.hash(bytes) |> Base.encode16(case: :lower)

  describe "verify_erts/2" do
    defp custom_erts(%Mix.Release{options: options}, name),
      do: options[:burrito][:targets][name][:custom_erts]

    defp verify(release, lock, tmp_dir, env \\ %{}),
      do: Release.verify_erts(release, lock: lock, env: env, stage_root: tmp_dir)

    test "when every target's tarball matches the lock, points each target at a checked copy in a private directory",
         %{tmp_dir: tmp_dir} do
      {tarballs, lock} = setup_erts(tmp_dir, %{})

      verified = verify(release(tarballs), lock, tmp_dir)

      for {name, source} <- tarballs do
        staged = custom_erts(verified, name)
        assert staged != source
        assert File.read!(staged) == File.read!(source)
        assert (File.stat!(Path.dirname(staged)).mode &&& 0o777) == 0o700
      end
    end

    test "when a tarball is swapped after the check, Burrito still gets the checked bytes",
         %{tmp_dir: tmp_dir} do
      {tarballs, lock} = setup_erts(tmp_dir, %{})
      verified = verify(release(tarballs), lock, tmp_dir)

      File.write!(tarballs.linux_x86_64, "tampered erts")

      assert File.read!(custom_erts(verified, :linux_x86_64)) == "x86 erts"
    end

    # A real `elixir` process: the private directory has to outlive verify_erts
    # (Burrito.wrap reads the copy later) and go when the release run ends.
    defp run_release(lock, root, target) do
      script = """
      [lock, root, target] = System.argv()
      targets = [{String.to_atom(target), [custom_erts: Path.join(root, target <> ".tar.gz")]}]
      release = struct(Mix.Release, name: :rsolv_host, options: [burrito: [targets: targets]])
      verified = RsolvHost.Release.verify_erts(release, lock: lock, env: %{}, stage_root: root)
      IO.puts(File.regular?(verified.options[:burrito][:targets][String.to_atom(target)][:custom_erts]))
      """

      ebin = Path.dirname(:code.which(Release))

      System.cmd("elixir", ["-pa", ebin, "-e", script, lock, root, target],
        stderr_to_stdout: true
      )
    end

    defp staged_dirs(root), do: Path.wildcard(Path.join(root, "rsolv-host-erts-*"))

    test "when the release run ends, removes the private directory it staged the copy in",
         %{tmp_dir: tmp_dir} do
      {_tarballs, lock} = setup_erts(tmp_dir, %{})

      assert {"true\n", 0} = run_release(lock, tmp_dir, "linux_x86_64")
      assert staged_dirs(tmp_dir) == []
    end

    test "when the check raises, still removes the private directory", %{tmp_dir: tmp_dir} do
      {_tarballs, lock} = setup_erts(tmp_dir, %{linux_x86_64: String.duplicate("0", 64)})

      assert {out, 1} = run_release(lock, tmp_dir, "linux_x86_64")
      assert out =~ "linux_x86_64"
      assert staged_dirs(tmp_dir) == []
    end

    test "when a tarball's hash differs from the lock, raises naming the target",
         %{tmp_dir: tmp_dir} do
      {tarballs, lock} = setup_erts(tmp_dir, %{linux_aarch64: String.duplicate("0", 64)})

      assert_raise Mix.Error, ~r/linux_aarch64.*SHA-256/, fn ->
        verify(release(tarballs), lock, tmp_dir)
      end
    end

    test "when a tarball is missing, raises naming the target", %{tmp_dir: tmp_dir} do
      {tarballs, lock} = setup_erts(tmp_dir, %{})
      File.rm!(tarballs.linux_x86_64)

      assert_raise Mix.Error, ~r/linux_x86_64/, fn ->
        verify(release(tarballs), lock, tmp_dir)
      end
    end

    test "when a target's lock hash is empty, raises naming the target", %{tmp_dir: tmp_dir} do
      {tarballs, lock} = setup_erts(tmp_dir, %{linux_aarch64: ""})

      assert_raise Mix.Error, ~r/linux_aarch64/, fn ->
        verify(release(tarballs), lock, tmp_dir)
      end
    end

    test "when BURRITO_TARGET picks one target, only that one is checked", %{tmp_dir: tmp_dir} do
      {tarballs, lock} = setup_erts(tmp_dir, %{linux_aarch64: ""})
      verified = verify(release(tarballs), lock, tmp_dir, %{"BURRITO_TARGET" => "linux_x86_64"})

      assert File.read!(custom_erts(verified, :linux_x86_64)) == "x86 erts"
    end

    test "when BURRITO_TARGET picks a target whose hash differs, raises", %{tmp_dir: tmp_dir} do
      {tarballs, lock} = setup_erts(tmp_dir, %{linux_x86_64: String.duplicate("0", 64)})
      env = %{"BURRITO_TARGET" => "linux_x86_64"}

      assert_raise Mix.Error, ~r/linux_x86_64/, fn ->
        verify(release(tarballs), lock, tmp_dir, env)
      end
    end

    test "when a target has no custom_erts (Burrito's downloaded musl ERTS), raises",
         %{tmp_dir: tmp_dir} do
      {_tarballs, lock} = setup_erts(tmp_dir, %{})

      release =
        struct(Mix.Release,
          name: :rsolv_host,
          options: [burrito: [targets: [linux_x86_64: [os: :linux, cpu: :x86_64]]]]
        )

      assert_raise Mix.Error, ~r/linux_x86_64.*custom_erts/, fn ->
        verify(release, lock, tmp_dir)
      end
    end

    test "when a target's custom_erts is a URL, raises", %{tmp_dir: tmp_dir} do
      {_tarballs, lock} = setup_erts(tmp_dir, %{})
      url = "https://example.invalid/linux_x86_64.tar.gz"

      release =
        struct(Mix.Release,
          name: :rsolv_host,
          options: [
            burrito: [targets: [linux_x86_64: [os: :linux, cpu: :x86_64, custom_erts: url]]]
          ]
        )

      assert_raise Mix.Error, ~r/linux_x86_64/, fn ->
        verify(release, lock, tmp_dir)
      end
    end

    test "when a target isn't in the lock, raises", %{tmp_dir: tmp_dir} do
      {tarballs, lock} = setup_erts(tmp_dir, %{})
      release = release(Map.put(tarballs, :linux_riscv64, tarballs.linux_x86_64))

      assert_raise Mix.Error, ~r/linux_riscv64/, fn ->
        verify(release, lock, tmp_dir)
      end
    end
  end

  describe "NoMuslLoader.execute/1" do
    defp context(tmp_dir, extra_build_env) do
      File.mkdir_p!(Path.join(tmp_dir, "src"))

      struct(Burrito.Builder.Context,
        self_dir: tmp_dir,
        extra_build_env: extra_build_env,
        halted: false
      )
    end

    test "when no musl loader path is set, writes an empty musl-runtime.so for the wrapper build",
         %{tmp_dir: tmp_dir} do
      context = context(tmp_dir, [{"__BURRITO_RELEASE_NAME", "rsolv_host"}])

      assert Release.NoMuslLoader.execute(context) == context
      assert File.read!(Path.join([tmp_dir, "src", "musl-runtime.so"])) == ""
    end

    test "when Burrito asks for a musl loader in /tmp, raises", %{tmp_dir: tmp_dir} do
      context = context(tmp_dir, [{"__BURRITO_MUSL_RUNTIME_PATH", "/tmp/libc-musl-x.so"}])

      assert_raise Mix.Error, ~r/musl/, fn -> Release.NoMuslLoader.execute(context) end
      refute File.exists?(Path.join([tmp_dir, "src", "musl-runtime.so"]))
    end
  end

  describe "PatchLauncher.execute/1" do
    @patched %{
      "erlang_launcher.zig" => "2d0e8aa845e8ae2d4f2e5e935ef5ba01ae851e0c17edd0cc9801dd22db2eb070",
      "wrapper.zig" => "fe185a45878130319ec70e4a092c4d75831955b3875b20615e4ea1c9829dfa52",
      "rsolvhost.zig" => "0f7136db3061690be151854577bb909afad783518a0084e9cb955a142bade8db"
    }
    # patch => {the file it's detected by, its marker there, the files it touches}
    @patches %{
      "burrito-launcher-env.patch" =>
        {"erlang_launcher.zig", "rsolvhostScrubEnv", ["erlang_launcher.zig"]},
      "burrito-atomic-install.patch" =>
        {"wrapper.zig", "rsolvhostInstall", ["wrapper.zig", "rsolvhost.zig"]}
    }

    # Burrito 1.6.0's own sources, in a copy of its src/ under tmp_dir.
    defp burrito_copy(tmp_dir) do
      src = Path.join(tmp_dir, "src")
      File.mkdir_p!(src)
      deps_src = Path.join(Mix.Project.deps_paths()[:burrito], "src")

      for {patch, {detect, marker, files}} <- @patches do
        for file <- files,
            File.exists?(Path.join(deps_src, file)),
            do: File.cp!(Path.join(deps_src, file), Path.join(src, file))

        if File.read!(Path.join(src, detect)) =~ marker do
          patch = Path.expand("../../patches/#{patch}", __DIR__)
          {_out, 0} = System.cmd("patch", ["--batch", "-R", "-p1", "-d", tmp_dir, "-i", patch])
        end
      end

      struct(Burrito.Builder.Context, self_dir: tmp_dir, extra_build_env: [], halted: false)
    end

    defp src_sha256(tmp_dir, file), do: tmp_dir |> Path.join("src/#{file}") |> sha256_of()
    defp sha256_of(path), do: path |> File.read!() |> sha256()

    test "when the sources are Burrito 1.6.0's, patches the launcher to scrub the VM's environment and the wrapper to install atomically",
         %{tmp_dir: tmp_dir} do
      context = burrito_copy(tmp_dir)
      refute File.exists?(Path.join(tmp_dir, "src/rsolvhost.zig"))

      assert Release.PatchLauncher.execute(context) == context

      for {file, sha} <- @patched, do: assert(src_sha256(tmp_dir, file) == sha, file)

      assert File.read!(Path.join(tmp_dir, "src/erlang_launcher.zig")) =~
               "rsolvhostScrubEnv(env_map);"

      assert File.read!(Path.join(tmp_dir, "src/wrapper.zig")) =~
               "try rsolvhostInstall(io, arena, install_dir, metadata_path);"
    end

    test "when the sources are already patched, leaves them as they are", %{tmp_dir: tmp_dir} do
      context = burrito_copy(tmp_dir)
      Release.PatchLauncher.execute(context)

      assert Release.PatchLauncher.execute(context) == context
      for {file, sha} <- @patched, do: assert(src_sha256(tmp_dir, file) == sha, file)
    end

    for file <- ["erlang_launcher.zig", "wrapper.zig"] do
      test "when #{file} is neither (another Burrito), raises and leaves it", %{tmp_dir: tmp_dir} do
        context = burrito_copy(tmp_dir)
        path = Path.join(tmp_dir, "src/#{unquote(file)}")
        File.write!(path, "pub fn main() void {}\n")

        assert_raise Mix.Error, ~r/#{Regex.escape(unquote(file))}/, fn ->
          Release.PatchLauncher.execute(context)
        end

        assert File.read!(path) == "pub fn main() void {}\n"
      end
    end

    test "when an rsolvhost.zig that isn't the patch's is already there, raises and leaves it",
         %{tmp_dir: tmp_dir} do
      context = burrito_copy(tmp_dir)
      path = Path.join(tmp_dir, "src/rsolvhost.zig")
      File.write!(path, "pub fn sweep() void {}\n")

      assert_raise Mix.Error, ~r/rsolvhost\.zig/, fn -> Release.PatchLauncher.execute(context) end

      assert File.read!(path) == "pub fn sweep() void {}\n"
      assert src_sha256(tmp_dir, "wrapper.zig") != @patched["wrapper.zig"]
    end
  end
end
