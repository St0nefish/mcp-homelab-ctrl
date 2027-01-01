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
        out = box4.fail(f"hlctrl -o json {args} </dev/null 2>&1")
        print(f"refused {args}: {out}")
        return out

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

    with subtest("without the deploy account nothing changes, and the error says so"):
        box4.fail("test -e /root/.config/hlctrl/k3s-deploy.kubeconfig")
        out = refused("k3s diff media")
        assert "k3s-deploy.kubeconfig" in out and "sets it up" in out, out

    with subtest("the deploy credential is good for the namespaces it was given"):
        box4.succeed("k3s kubectl apply -f ${../k3s/hlctrl-deploy.yaml}")
        box4.succeed("systemctl restart hlctrl-k3s-kubeconfig.service")
        assert "allow-namespace" in refused("k3s stop media/both")
        box4.fail("sh ${../k3s/allow-namespace.sh} kube-system")
        box4.succeed("sh ${../k3s/allow-namespace.sh} media")
        dk = "k3s kubectl --kubeconfig /root/.config/hlctrl/k3s-deploy.kubeconfig"
        assert "Forbidden" in box4.fail(f"{dk} -n media get secrets 2>&1")
        assert "Forbidden" in box4.fail(f"{dk} -n hlctrl get deployments 2>&1")
        assert "orbidden" in box4.fail(
            f"{dk} -n media create rolebinding x --clusterrole=cluster-admin"
            " --serviceaccount=hlctrl:hlctrl-deploy 2>&1"
        )

    with subtest("a diff over what kubectl applied, and an apply of it"):
        box4.succeed("sed -i 's/echo from k3s/echo anew from k3s/' /srv/k3s/media/app.yaml")
        plan = cli("k3s diff media")
        changed = {c["name"]: c for c in plan["changes"] if c["kind"] == "Deployment"}
        assert list(changed) == ["both"], plan
        assert any("args" in f["path"] for f in changed["both"]["fields"]), plan
        assert "only-in-the-cluster" not in json.dumps(plan), plan
        assert [u["kind"] for u in plan["unmanaged"]] == ["Namespace"], plan
        assert plan["items"] == [], plan
        # Docker runs a project of that name: the owner says so, or nothing starts.
        assert "--beside-compose" in refused("k3s apply media")
        done = cli("k3s apply media --wait-seconds 120 --beside-compose")
        assert done["settled"], done
        assert "anew from k3s" in cli("logs media/both")["lines"]
        again = cli("k3s diff media")
        # A Secret's content is compared too, and never shown.
        assert again["changes"] == [], again
        kube("-n media create secret generic plain --from-literal=a=one-value")
        box4.succeed("cp /srv/k3s/media/app.yaml /tmp/app.yaml")
        box4.succeed(
            "printf -- '---\napiVersion: v1\nkind: Secret\nmetadata:\n  name: plain\n"
            "stringData:\n  a: another-value\n  b: more\n' >> /srv/k3s/media/app.yaml"
        )
        plan = cli("k3s diff media")
        assert [(c["name"], c["action"]) for c in plan["changes"]] == [("plain", "update")], plan
        assert [f["path"] for f in plan["changes"][0]["fields"]] == ["data.a", "data.b"], plan
        assert "value" not in json.dumps(plan), plan
        box4.succeed("cp /tmp/app.yaml /srv/k3s/media/app.yaml")

    with subtest("a render reaches nothing outside the application"):
        box4.succeed(
            "mkdir -p /srv/k3s/evil/github.com/o/r;"
            "printf 'resources: [github.com/o/r]\n' > /srv/k3s/evil/kustomization.yaml;"
            "printf 'resources: []\n' > /srv/k3s/evil/github.com/o/r/kustomization.yaml"
        )
        assert "not in the application" in refused("k3s diff evil")

    with subtest("a link others can change is not mounted"):
        box4.succeed(
            "mkdir -m 777 /srv/data/loose; ln -s /etc /srv/data/loose/in;"
            "sed -i 's,/srv/data/media/in,/srv/data/loose/in,' /srv/k3s/media/app.yaml"
        )
        assert "floor:host_path_link" in refused("k3s apply media --beside-compose")
        box4.succeed("cp /tmp/app.yaml /srv/k3s/media/app.yaml")

    with subtest("claims that go with a StatefulSet's pods are said first"):
        box4.succeed("k3s kubectl apply -f ${./k3s-node-claims.yaml}")
        box4.wait_until_succeeds("k3s kubectl -n media get pvc data-db-0")
        assert "media/data-db-0" in refused("k3s stop media/db")
        kube("-n media get pvc data-db-0")
        cli("k3s stop media/db --delete-claims --wait-seconds 0")
        box4.wait_until_fails("k3s kubectl -n media get pvc data-db-0")
        kube("-n media delete statefulset db")

    with subtest("the floor: no pod mounts it, by the helper or by kubectl"):
        box4.succeed("cp /srv/k3s/media/app.yaml /tmp/good.yaml")
        box4.succeed("sed -i 's,/srv/data/media/in,/var/lib/rancher/k3s,' /srv/k3s/media/app.yaml")
        assert "host_path" in refused("k3s apply media")
        # One that ran before the cluster refused it.
        box4.succeed("k3s kubectl apply -f ${./k3s-node-floor.yaml}")
        kube("-n media rollout status deploy/monitor --timeout=120s")
        box4.succeed("k3s kubectl apply -f ${../k3s/hlctrl-host-paths.yaml}")
        box4.wait_until_succeeds(
            "(k3s kubectl apply -k /srv/k3s/media --dry-run=server 2>&1 || true)"
            " | grep 'no pod may mount'"
        )

        def pod(path):
            spec = {"containers": [{"name": "a", "image": "test.local/busybox:latest"}],
                    "volumes": [{"name": "v", "hostPath": {"path": path}}]}
            return json.dumps({"apiVersion": "v1", "kind": "Pod",
                               "metadata": {"name": "probe", "namespace": "media"}, "spec": spec})

        for bad in ("/", "/proc", "/proc/1/", "/var/run", "/var/lib", "/run/k3s/containerd",
                    "/dev", "//root", "/srv/./x", "/etc/sudoers.d/x"):
            out = box4.fail(f"echo '{pod(bad)}' | k3s kubectl create --dry-run=server -f - 2>&1")
            assert "hlctrl-host-paths" in out, (bad, out)
        for good in ("/srv/data", "/var/run/docker.sock", "/dev/dri", "/procure", "/etc/hosts"):
            box4.succeed(f"echo '{pod(good)}' | k3s kubectl create --dry-run=server -f -")
        box4.succeed("cp /tmp/good.yaml /srv/k3s/media/app.yaml")
        # What is there already may still change, and makes its pods again.
        kube("-n media scale deploy/off --replicas=0")
        for again in ("delete pod -l app=monitor", "rollout restart deploy/monitor"):
            kube(f"-n media {again}")
            kube("-n media rollout status deploy/monitor --timeout=120s")
        rs = json.loads(kube("-n media get rs -l app=monitor -o json"))["items"][0]
        rs = {"apiVersion": "apps/v1", "kind": "ReplicaSet", "spec": rs["spec"],
              "metadata": {"name": "probe", "namespace": "media"}}
        out = box4.fail(
            f"echo '{json.dumps(rs)}' | k3s kubectl create --dry-run=server -f - 2>&1"
        )
        assert "hlctrl-host-paths" in out, out
        kube("-n media delete deploy monitor")

    with subtest("stop, start and restart"):
        assert cli("k3s stop media/both")["replicas"] == 0
        assert "scaled to zero" in refused("logs media/both")
        assert "--beside-compose" in refused("k3s start media/both")
        out = cli("k3s start media/both --wait-seconds 120 --beside-compose")
        assert out["replicas"] == 1 and out["settled"], out
        before = kube("-n media get pod -l app=both -o name")
        assert cli("k3s restart media/both --wait-seconds 120")["settled"]
        box4.wait_until_succeeds(
            f"test \"$(k3s kubectl -n media get pod -l app=both -o name)\" != '{before.strip()}'"
        )

    with subtest("exec keeps the exit code, and scrubs"):
        out = cli("k3s exec media/media -- sh -c 'echo $KNOWN; echo err >&2; exit 3'")
        assert out["exit_code"] == 3, out
        assert out["stdout"] == "<redacted>\n" and "err" in out["stderr"], out

    with subtest("a job: the workload's environment, its log, and its end"):
        job = cli("k3s job-start media/media -- sh -c 'echo job with $KNOWN'")
        name = job["name"]
        box4.wait_until_succeeds(
            f"hlctrl -o json k3s job-status {name} </dev/null"
            " | jq -e '.jobs[0].state == \"succeeded\"'",
            timeout=120,
        )
        assert "job with <redacted>" in cli(f"logs {name}")["lines"]
        cli(f"k3s job-remove {name}")
        assert cli("k3s job-status")["jobs"] == []
        name = cli("k3s job-start media/media -- /no/such/program")["name"]
        box4.wait_until_succeeds(
            f"hlctrl -o json k3s job-status {name} </dev/null"
            " | jq -e '.jobs[0].state == \"failed\"'",
            timeout=120,
        )
        cli(f"k3s job-remove {name}")

    with subtest("prune deletes what left the manifests, and only when asked"):
        box4.succeed(
            "printf 'resources:\n  - app.yaml\n  - extra.yaml\nnamespace: media\n"
            "secretGenerator:\n  - name: known\n    envs: [secrets/known.env]\n"
            "  - name: unknown\n    literals: [UNKNOWN=only-in-the-cluster]\n'"
            " > /srv/k3s/media/kustomization.yaml;"
            "printf 'apiVersion: v1\nkind: Service\nmetadata:\n  name: extra\n"
            "spec:\n  ports: [{port: 80}]\n  selector: {app: media}\n'"
            " > /srv/k3s/media/extra.yaml"
        )
        cli("k3s apply media --beside-compose")
        box4.succeed("sed -i /extra/d /srv/k3s/media/kustomization.yaml")
        plan = cli("k3s apply media --beside-compose")
        assert [o["name"] for o in plan["orphans"]] == ["extra"], plan
        kube("-n media get service extra")
        cli("k3s apply media --prune --beside-compose")
        box4.fail("k3s kubectl -n media get service extra")

    with subtest("compose does not start what k3s runs"):
        box4.succeed(
            "mkdir -p /srv/apps/both; printf 'services:\n  both:\n"
            "    image: test.local/busybox:latest\n' > /srv/apps/both/compose.yaml"
        )
        out = box4.fail("hlctrl compose up both --no-tui </dev/null 2>&1")
        assert "already runs both" in out and "--beside-k3s" in out, out

    with subtest("remove deletes what the application made, and nothing else"):
        kube("-n media create configmap by-hand")
        listed = cli("k3s remove media --preflight")
        kube("-n media get deploy media")
        assert {o["name"] for o in listed["objects"]} >= {"media", "both", "off"}, listed
        cli("k3s remove media")
        box4.wait_until_fails("k3s kubectl -n media get deploy -o name | grep .")
        kube("-n media get configmap by-hand")
        box4.succeed("k3s kubectl apply -k /srv/k3s/media")
        kube("-n media rollout status deploy/media --timeout=300s")
        kube("-n media rollout status deploy/both --timeout=300s")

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
