#!/usr/bin/env bash
# Builds every CTF box image this orchestrator's specs expect
# (orchestrator/boxes/specs/*.yaml), plus pulls the two extra images
# Legendary's nested Docker daemon needs preloaded (see
# orchestrator/boxes/specs/legendary-ferrymans-relay.yaml's
# nested_docker.extra_preload_images -- that nested daemon has no
# internet egress, so alpine must already be present, not pulled live).
#
# Single-host boxes have boxes-src/<box_id>/docker/Dockerfile directly
# and build ONE image, ctf-boxes/<box_id>:latest. Multi-host boxes have
# boxes-src/<box_id>/docker/<service>/Dockerfile, one per service, and
# build one image per service, ctf-boxes/<box_id>-<service>:latest --
# matching exactly how each box's spec YAML names its own `image:` field.
#
# Optionally takes one or more box_ids as arguments to rebuild just
# those (e.g. after `./scripts/rebuild_boxes.sh <box_id>...` pulls in a
# source fix) instead of every box -- skips the nested-daemon image
# pull step in that case, since it's independent of any single box.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

ONLY_BOXES=("$@")

built=()
failed=()

for box_dir in boxes-src/*/; do
    [[ -d "$box_dir" ]] || continue
    box_id="$(basename "$box_dir")"
    if ((${#ONLY_BOXES[@]} > 0)); then
        found=0
        for wanted in "${ONLY_BOXES[@]}"; do
            [[ "$wanted" == "$box_id" ]] && found=1 && break
        done
        ((found)) || continue
    fi
    # VM-only boxes (spec yaml says vm_only: true) have no Docker image
    # by design -- never treat their Dockerfile-less dir as a failure.
    if grep -q "^vm_only: true" "orchestrator/boxes/specs/${box_id}.yaml" 2>/dev/null; then
        continue
    fi
    found_dockerfile=0

    if [[ -f "${box_dir}docker/Dockerfile" ]]; then
        found_dockerfile=1
        tag="ctf-boxes/${box_id}:latest"
        echo "==> Building ${tag}"
        if docker build -f "${box_dir}docker/Dockerfile" -t "$tag" "$box_dir"; then
            built+=("$tag")
        else
            failed+=("$tag")
        fi
    else
        for dockerfile in "${box_dir}"docker/*/Dockerfile; do
            [[ -f "$dockerfile" ]] || continue
            found_dockerfile=1
            service="$(basename "$(dirname "$dockerfile")")"
            tag="ctf-boxes/${box_id}-${service}:latest"
            echo "==> Building ${tag}"
            if docker build -f "$dockerfile" -t "$tag" "$box_dir"; then
                built+=("$tag")
            else
                failed+=("$tag")
            fi
        done
    fi

    # No Dockerfile anywhere under this box dir means the dir is empty
    # -- almost always an uninitialized git submodule (boxes-src/<box>/
    # cloned without --recurse-submodules / `git submodule update
    # --init`). That must be a loud FAILURE, not silence: previously
    # this case built nothing, added nothing to built/failed, and the
    # script exited 0 with the box simply absent.
    if [[ "$found_dockerfile" -eq 0 ]]; then
        echo "==> ERROR: no Dockerfile found for ${box_id} in ${box_dir} -- empty directory (uninitialized submodule?). Run: git submodule update --init --recursive" >&2
        failed+=("${box_id} (no Dockerfile found -- empty/uninitialized submodule? Run: git submodule update --init --recursive)")
    fi
done

if ((${#ONLY_BOXES[@]} > 0)); then
    echo "==> Skipping nested-daemon prerequisite pull (only rebuilding: ${ONLY_BOXES[*]})"
else
echo "==> Pulling ctf-boxes/legendary-ferrymans-relay's nested-daemon prerequisites"
for image in docker:27-dind alpine:latest; do
    # Pull only if missing: on reruns/offline hosts an unconditional pull
    # failure used to fail the whole build (and gate service startup).
    if docker image inspect "$image" >/dev/null 2>&1; then
        echo "    present ${image}"
        built+=("$image")
        continue
    fi
    echo "    pulling ${image}"
    if docker pull "$image" > /dev/null; then
        built+=("$image")
    else
        failed+=("$image")
    fi
done
fi

echo
echo "==================== build_boxes.sh summary ===================="
printf 'Built/pulled (%d):\n' "${#built[@]}"
printf '  %s\n' "${built[@]}"
if ((${#failed[@]} > 0)); then
    printf 'FAILED (%d):\n' "${#failed[@]}"
    printf '  %s\n' "${failed[@]}"
    exit 1
fi
echo "All images built/pulled successfully."
