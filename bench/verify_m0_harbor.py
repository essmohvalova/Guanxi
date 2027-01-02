"""Verify the frozen M0 corpus using public Native Harbor downloads only."""

import asyncio
import hashlib
from importlib.metadata import version
import json
from pathlib import Path
import tempfile
from urllib.request import Request, urlopen

from m0_corpus import CATALOG, parse_json, resolve_corpus

UPSTREAM = "https://api.github.com/repos/harbor-framework/terminal-bench"
RAW = "https://raw.githubusercontent.com/harbor-framework/terminal-bench"
SOURCE_FILES = ("environment/Dockerfile", "tests/Dockerfile", "tests/test.sh", "solution/solve.sh")


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def require(actual, expected, label):
    if actual != expected:
        raise ValueError(f"{label} differs from the frozen M0 corpus")


def revision_identity(entry):
    return (str(entry.revision), entry.version, entry.content_hash.removeprefix("sha256:"))


def dataset_index(snapshot, dataset):
    require(f"{snapshot.organization_name}/{snapshot.dataset_name}", dataset["name"], "Dataset name")
    require(revision_identity(snapshot),
            (str(dataset["hub_revision"]), dataset["release"], dataset["dataset_digest"]),
            "Dataset identity")
    require(snapshot.yanked_at, None, "Dataset withdrawal")
    require(len(snapshot.tasks), dataset["task_count"], "Task count")
    entries = {}
    for task in snapshot.tasks:
        if not task.available or not task.organization_name or not task.task_name or task.yanked_at:
            raise ValueError("Dataset contains unavailable tasks")
        task_id = f"{task.organization_name}/{task.task_name}"
        if task_id in entries:
            raise ValueError(f"Duplicate dataset task: {task_id}")
        entries[task_id] = revision_identity(task)
    return entries


def verify_config(task, config):
    task_id = task["task_id"]
    require(config.task.name, task_id, "Task config ID")
    require(config.task.version, task["task_config_version"], f"{task_id} config version")
    require(config.schema_version, task["task_config_schema"], f"{task_id} schema")
    require(config.artifacts, task["artifacts"], f"{task_id} artifacts")
    require(config.verifier.environment_mode.value, task["verifier_mode"], f"{task_id} verifier mode")
    require(bool(config.steps), False, f"{task_id} multi-step")
    for role, phase, env in (
        ("agent", config.agent, config.environment),
        ("verifier", config.verifier, config.verifier.environment),
    ):
        recorded = {
            field: getattr(env, field) for field in
            ("docker_image", "cpus", "memory_mb", "storage_mb", "gpus", "build_timeout_sec")
        }
        recorded["timeout_sec"] = phase.timeout_sec
        recorded["baseline_network"] = env.resolve_baseline().network_mode.value
        policy = phase.explicit_phase_policy()
        recorded["phase_network"] = policy.network_mode.value if policy else None
        require(recorded, task[role], f"{task_id} {role} configuration")


def get(url):
    with urlopen(url, timeout=30) as response:
        return response.read()


def verify_upstream_tag(dataset):
    tag = json.loads(get(f"{UPSTREAM}/git/ref/tags/{dataset['upstream_tag']}"))["object"]
    require((tag["type"], tag["sha"]), ("commit", dataset["upstream_sha"]), "Upstream tag")


def verify_image_manifests(tasks):
    repository = "harborframework/terminal-bench"
    auth = get(f"https://auth.docker.io/token?service=registry.docker.io&scope=repository:{repository}:pull")
    token = json.loads(auth)["token"]
    media_types = (
        "application/vnd.oci.image.index.v1+json",
        "application/vnd.oci.image.manifest.v1+json",
        "application/vnd.docker.distribution.manifest.list.v2+json",
        "application/vnd.docker.distribution.manifest.v2+json",
    )
    for task in tasks:
        for role in ("agent", "verifier"):
            ref = task[role]["docker_image"]
            name, image_digest = ref.split("@")
            require(name.split(":")[0], repository, "Image repository")
            request = Request(
                f"https://registry-1.docker.io/v2/{repository}/manifests/{image_digest}",
                headers={"Authorization": f"Bearer {token}", "Accept": ", ".join(media_types)},
                method="HEAD",
            )
            with urlopen(request, timeout=30) as response:
                require(response.status, 200, f"{task['task_id']} {role} image status")
                require(response.headers.get("Docker-Content-Digest"), image_digest,
                        f"{task['task_id']} {role} image digest")


def verify_files(task, path, upstream_sha):
    slug = path.name
    require(set(task["upstream_file_sha256"]), set(SOURCE_FILES), f"{slug} evidence files")
    for name in SOURCE_FILES:
        expected = task["upstream_file_sha256"][name]
        upstream = get(f"{RAW}/{upstream_sha}/tasks/{slug}/{name}")
        require(sha256(upstream), expected, f"{slug} upstream {name}")
        local = (path / name).read_bytes()
        require(sha256(local), expected, f"{slug} Hub {name}")
    if slug == "fin-saccr-rwa":
        oracle = (path / "solution/solve.sh").read_text(encoding="utf-8")
        if "python3 -m pip install --no-cache-dir openpyxl==3.1.5" not in oracle.splitlines():
            raise ValueError("fin-saccr-rwa Oracle dependency changed")


async def verify(catalog):
    from harbor.api.client import api_client_scope, create_client
    from harbor.api.packages import dataset_manifest
    from harbor.models.task.config import TaskConfig
    from harbor.models.task.id import PackageTaskId
    from harbor.publisher.packager import Packager
    from harbor.tasks.client import TaskClient

    dataset = catalog["dataset"]
    verify_upstream_tag(dataset)
    organization, name = dataset["name"].split("/")
    async with api_client_scope(), create_client() as api:
        indices = []
        for ref in (str(dataset["hub_revision"]), dataset["release"]):
            snapshot = await dataset_manifest(api, organization=organization, name=name, ref=ref)
            if snapshot is None:
                raise ValueError(f"Missing dataset ref: {ref}")
            indices.append(dataset_index(snapshot, dataset))
        require(indices[0], indices[1], "Dataset ref task identities")
        index_bytes = json.dumps(indices[0], sort_keys=True, ensure_ascii=False,
                                 separators=(",", ":")).encode("utf-8")
        require(sha256(index_bytes), dataset["task_index_sha256"], "Frozen dataset task index")

        ids = []
        for task in catalog["tasks"]:
            task_id = task["task_id"]
            identity = (task["revision"], task["hub_version"], task["task_digest"])
            require(indices[0].get(task_id), identity, task_id)
            org, slug = task_id.split("/")
            ids.append(PackageTaskId(org=org, name=slug, ref=f"sha256:{task['task_digest']}"))

        with tempfile.TemporaryDirectory(prefix="guanxi-tb-metadata-") as directory:
            result = await TaskClient().download_tasks(ids, output_dir=Path(directory), export=True)
            downloads = {item.path.name: item for item in result.results}
            require(len(result.results), len(ids), "Number of downloaded packages")
            require(set(downloads), {task.name for task in ids}, "Downloaded task names")
            for task in catalog["tasks"]:
                slug = task["task_id"].split("/")[1]
                item = downloads[slug]
                require(item.content_hash, task["task_digest"], f"{slug} resolved digest")
                content_hash, _ = Packager.compute_content_hash(item.path)
                require(content_hash, task["task_digest"], f"{slug} recomputed package digest")
                toml = (item.path / "task.toml").read_bytes()
                require(sha256(toml), task["task_toml_sha256"], f"{slug} Hub TOML")
                verify_config(task, TaskConfig.model_validate_toml(toml.decode()))
                verify_files(task, item.path, dataset["upstream_sha"])


def main():
    catalog = parse_json(CATALOG.read_bytes())
    resolve_corpus(catalog)
    actual = version("harbor")
    require(actual, catalog["dataset"]["harbor_version"], "Harbor version")
    asyncio.run(verify(catalog))
    tasks = catalog["tasks"]
    verify_image_manifests(tasks)
    print(f"Native Harbor {actual}: 2 dataset refs, {catalog['dataset']['task_count']} task identities,"
          f" {len(tasks)} rehashed packages, {len(tasks) * len(SOURCE_FILES)} upstream file matches,"
          f" {2 * len(tasks)} image manifest digests")


if __name__ == "__main__":
    main()
