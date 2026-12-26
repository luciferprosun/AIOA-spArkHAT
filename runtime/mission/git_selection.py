"""Review owner-selected files against the enrolled source and the actual CPL patch."""
from runtime.mission.contracts import logical_id
from runtime.mission.git_publish import GitSourceSnapshot, VerifiedPatchSet, git_object
from runtime.mission.project_recipe import PythonRepositoryRecipe
from runtime.mission.warrant import require


def edit_context(source, recipe, task_id):
    require(type(source) is GitSourceSnapshot and not source.publication_projection
            and type(recipe) is PythonRepositoryRecipe
            and (recipe.repository_id, recipe.source_base_sha) == (source.repository_id, source.source_base_sha),
            "GIT_SELECTED_SOURCE_CHANGED")
    files = dict(source.files)
    bases = {path: git_object("blob", files[path]) if path in files else None for path in recipe.allowed_paths}
    return {"repository_id": source.repository_id, "workspace_id": source.workspace_id,
            "task_id": logical_id(task_id), "base_ref": source.ref, "base_sha": source.source_base_sha,
            "base_tree_sha": source.git_tree_sha, "recipe_sha256": recipe.digest, "base_blobs": bases}


def review_selection(source, recipe, preparation, selection):
    require(type(preparation) is VerifiedPatchSet, "GIT_SELECTED_SOURCE_CHANGED")
    patch = preparation.patchset
    context = edit_context(source, recipe, patch.task_id)
    allowed = context.pop("base_blobs")
    require(type(selection) is dict and set(selection) == set(context) | {"base_blobs"}
            and all(selection[key] == value for key, value in context.items())
            and (patch.repository_id, patch.workspace_id, patch.source_base_sha, patch.base_tree_sha256)
            == (source.repository_id, source.workspace_id, source.source_base_sha, source.export_tree_sha256),
            "GIT_SELECTED_SOURCE_CHANGED")
    blobs = selection["base_blobs"]
    paths = {change.path for change in patch.files}
    require(type(blobs) is dict and set(blobs) == paths and paths <= allowed.keys()
            and all(change.operation in ("ADD", "MODIFY") for change in patch.files),
            "GIT_SELECTED_PATHS_CHANGED")
    preimages = dict(preparation.preimages)
    for path in paths:
        before = preimages.get(path)
        oid = None if before is None else git_object("blob", before)
        require(blobs[path] == allowed[path] == oid, "GIT_SELECTED_BLOB_CHANGED")
    return {**context, "base_blobs": {path: allowed[path] for path in sorted(paths)}}
