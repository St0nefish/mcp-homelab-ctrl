# A node that runs Docker and a real k3s, read by the CLI the way the controller reads it:
# hlctrl -> ssh -> hlctrl-priv relay -> the helper's socket -> k3s kubectl -> the API. What the
# unit tests answer from a script is answered here by kubectl, the API server and its RBAC.
#
# Needs /dev/kvm. Run it with: docker/dev/nix-check.sh k3s-node
{ pkgs, hlctrl, module }:

let
  # One image under two names, so nothing is pulled: the sandbox has no network.
  busybox = pkgs.dockerTools.buildImage {
    name = "test.local/busybox";
    tag = "latest";
    copyToRoot = pkgs.pkgsStatic.busybox;
    config.Entrypoint = [ "/bin/sh" "-c" ];
    config.Cmd = [ "exec sleep 1000000" ];
  };
  state = pkgs.runCommand "state" { } ''
    mkdir -p $out/inventory
    cat > $out/inventory/nodes.yaml <<YAML
    nodes:
      box4:
        ssh_host: box4
        ssh_user: root
        kubernetes: true
    YAML
  '';
  manifests = ./k3s-node.yaml;
in
pkgs.testers.runNixOSTest {
  name = "hlctrl-k3s-node";
  nodes.box4 = { ... }: {
    imports = [ module ];
    virtualisation = {
      cores = 4;
      memorySize = 4096;
      diskSize = 8192;
      docker.enable = true;
    };
    networking.hosts."127.0.0.1" = [ "box4" ];
    services.openssh.enable = true;
    services.k3s = {
      enable = true;
      role = "server";
      images = [ busybox ];
      extraFlags = [
        "--disable=coredns,local-storage,metrics-server,servicelb,traefik"
        "--pause-image=test.local/busybox:latest"
      ];
    };
    services.hlctrl-priv = {
      enable = true;
      uid = 990;
      allowedSourceRanges = [ "127.0.0.1" ];
      k3sCredentials = true;
      policy = {
        version = 1;
        roots.apps = { path = "/srv/apps"; projects = true; };
        kubernetes.manifests = "/srv/k3s";
      };
    };
    systemd.tmpfiles.rules = [
      "d /srv/apps 0755 root root -"
      "d /srv/k3s/media/secrets 0700 root root -"
      "f /srv/k3s/media/secrets/known.env 0600 root root - KNOWN=a-value-the-files-hold"
    ];
    environment.systemPackages = [ hlctrl pkgs.jq ];
    environment.variables = {
      HL_STATE_REPO = "${state}";
      HL_STATE_SYNC = "off";
      SSH_IDENTITY_FILE = "/root/.ssh/id_ed25519";
    };
  };

  testScript = ''
    import json

    def cli(args):
        return json.loads(box4.succeed(f"hlctrl -o json {args} </dev/null"))

    def refused(args):
        return box4.fail(f"hlctrl -o json {args} </dev/null 2>&1")

    def kube(args):
        return box4.succeed(f"k3s kubectl {args}")

    box4.start()
    box4.wait_for_unit("sshd.service")
    box4.wait_for_unit("docker.service")
    box4.wait_for_unit("k3s.service")

    with subtest("a controller key, as a deployment installs it"):
        box4.succeed("ssh-keygen -q -t ed25519 -N ''' -f /root/.ssh/id_ed25519")
        box4.succeed(
            "mkdir -p /etc/ssh/authorized_keys.d;"
            "rm -f /etc/ssh/authorized_keys.d/hlctrl;"
            "{ printf 'restrict '; cat /root/.ssh/id_ed25519.pub; }"
            " > /etc/ssh/authorized_keys.d/hlctrl"
        )
        box4.succeed("ssh-keyscan box4 > /root/.ssh/known_hosts")

    with subtest("without the service account nothing is readable, and the error says so"):
        out = cli("status")
        assert "k3s credential" in out["nodes"][0]["kubernetes_error"], out

    with subtest("the credential is minted, short-lived and renewed by a timer"):
        box4.wait_until_succeeds("k3s kubectl apply -f ${../k3s/hlctrl-read.yaml}")
        box4.succeed("systemctl restart hlctrl-k3s-kubeconfig.service")
        box4.succeed("systemctl is-active hlctrl-k3s-kubeconfig.timer")
        box4.succeed("test $(stat -c %U:%a /root/.config/hlctrl/k3s-read.kubeconfig) = root:600")
        box4.fail("k3s kubectl -n hlctrl get secrets -o name | grep .")

    with subtest("workloads"):
        box4.succeed("docker load -i ${busybox}")
        box4.succeed(
            "docker run -d --name both-web-1 --label com.docker.compose.project=both"
            " --label com.docker.compose.service=both test.local/busybox:latest"
            " 'echo from docker; exec sleep 1000000'"
        )
        box4.succeed("cp ${manifests} /srv/k3s/media/app.yaml")
        box4.succeed("cp ${./k3s-node-kustomization.yaml} /srv/k3s/media/kustomization.yaml")
        box4.succeed("k3s kubectl apply -k /srv/k3s/media")
        for d in ("media", "both", "unknown"):
            kube(f"-n media rollout status deploy/{d} --timeout=300s")

    with subtest("which, status and inspect"):
        found = cli("which media/media")
        assert [w["name"] for w in found["kubernetes"]] == ["media"], found
        listed = cli("status --all")["nodes"][0]
        assert "kubernetes_error" not in listed, listed
        names = [w["name"] for w in listed["kubernetes"]]
        assert {"media", "both", "off", "unknown"} <= set(names), names
        pod = cli("inspect media/media")
        assert pod["engine"] == "kubernetes" and not pod.get("scrub_incomplete"), pod

    with subtest("a workload without a pod is not its neighbour"):
        assert "scaled to zero" in refused("logs media/off")

    with subtest("a log is scrubbed with what the files hold, and says when more is used"):
        box4.wait_until_succeeds("k3s kubectl -n media logs deploy/media | grep -q a-value")
        log = cli("logs media/media")
        assert "key=<redacted>" in log["lines"], log
        assert not log.get("scrub_incomplete"), log
        log = cli("logs media/unknown")
        assert log["scrub_incomplete"] is True, log

    with subtest("the previous run's log, and kubectl's words when there is none"):
        assert "previous terminated container" in refused("logs media/media --previous")
        pod = kube("-n media get pod -l app=media -o name").strip()
        box4.succeed(f"k3s kubectl -n media exec {pod} -- kill 1")
        box4.wait_until_succeeds(
            f"test $(k3s kubectl -n media get {pod}"
            " -o jsonpath='{.status.containerStatuses[0].restartCount}') = 1"
        )
        box4.wait_until_succeeds("hlctrl -o json logs media/media --previous </dev/null")

    with subtest("Docker and k3s share a name: the caller chooses"):
        out = refused("logs both")
        assert "engine" in out, out
        assert "from docker" in cli("logs both --engine docker")["lines"]
        assert "from k3s" in cli("logs both --engine kubernetes")["lines"]

    with subtest("a path names the pods that mount it, the scaled-down one too"):
        path = cli("which /srv/data/media")["paths"][0]
        users = {(b["workload"], b["relation"]) for b in path["kubernetes"]}
        assert users == {("media", "same"), ("off", "contains")}, path

    with subtest("the credential reads no Secret and writes nothing"):
        kc = "k3s kubectl --kubeconfig /root/.config/hlctrl/k3s-read.kubeconfig"
        assert "Forbidden" in box4.fail(f"{kc} -n media get secrets 2>&1")
        assert "Forbidden" in box4.fail(f"{kc} -n media get configmaps 2>&1")
        assert "Forbidden" in box4.fail(f"{kc} -n media delete pod --all 2>&1")
        assert "orbidden" in box4.fail(f"{kc} -n media exec deploy/media -- id 2>&1")

    with subtest("a revoked credential is said, and Docker still answers with a note"):
        kube("-n hlctrl delete serviceaccount hlctrl-read")
        box4.wait_until_succeeds(
            # The driver runs with pipefail, and the read is meant to fail.
            "(hlctrl -o json logs media/media </dev/null 2>&1 || true)"
            " | grep 'does not accept the credential'"
        )
        log = cli("logs both")
        assert "from docker" in log["lines"], log
        assert any("k3s was not searched" in n for n in log["notes"]), log

    with subtest("k3s down is not an empty answer"):
        box4.succeed("systemctl stop k3s.service")
        assert "kubernetes_error" in cli("status")["nodes"][0]
        notes = cli("which /srv/data/media")["paths"][0]["notes"]
        assert any("k3s was not checked" in n for n in notes), notes
  '';
}
