# Generated support file: caf-tool bazel (schema 1). Do not edit in generated projects.
"""Small CAF rules. No shell, implicit source reads, or secondary cache."""

def _task_impl(ctx):
    outputs = [ctx.actions.declare_file(ctx.label.name + "/" + p) for p in ctx.attr.outs]
    arguments = []
    for arg in ctx.attr.args:
        for name, out in zip(ctx.attr.outs, outputs):
            arg = arg.replace("$(out " + name + ")", out.path)
        arguments.append(ctx.expand_location(arg, targets = ctx.attr.srcs))
    ctx.actions.run(
        executable = ctx.executable.tool,
        tools = [ctx.attr.tool[DefaultInfo].files_to_run],
        inputs = depset(ctx.files.srcs),
        outputs = outputs,
        arguments = arguments,
        mnemonic = "CafTask",
        use_default_shell_env = False,
    )
    return [DefaultInfo(files = depset(outputs))]

caf_task = rule(
    implementation = _task_impl,
    attrs = {
        "tool": attr.label(executable = True, cfg = "exec", mandatory = True),
        "srcs": attr.label_list(allow_files = True),
        "outs": attr.string_list(mandatory = True),
        "args": attr.string_list(),
    },
)

def _artifact_impl(ctx):
    mapping = []
    for target, destination in ctx.attr.inputs.items():
        files = target[DefaultInfo].files.to_list()
        if len(files) != 1:
            fail("CAF input must provide exactly one file or directory: " + str(target.label))
        mapping.append([files[0].path, destination])
    spec = ctx.actions.declare_file(ctx.label.name + ".inputs.json")
    ctx.actions.write(spec, json.encode({"files": mapping, "directories": ctx.attr.empty_dirs}))
    output = ctx.actions.declare_file(ctx.label.name + ctx.attr.extension)
    manifest = ctx.actions.declare_file(ctx.label.name + ".manifest.json")
    ctx.actions.run(
        executable = ctx.executable.runner,
        tools = [ctx.attr.runner[DefaultInfo].files_to_run, ctx.executable.caf_tool],
        inputs = depset([ctx.file.config, spec] + ctx.files.inputs),
        outputs = [output, manifest],
        arguments = ["pack", ctx.executable.caf_tool.path, ctx.file.config.path, spec.path, output.path, manifest.path],
        mnemonic = "CafPack",
        execution_requirements = {tag: "1" for tag in ctx.attr.tags if tag in ["local", "no-remote", "no-remote-cache", "no-remote-exec"]},
        use_default_shell_env = False,
    )
    return [DefaultInfo(files = depset([output])), OutputGroupInfo(manifest = depset([manifest]))]

caf_artifact = rule(
    implementation = _artifact_impl,
    attrs = {
        "config": attr.label(allow_single_file = True, mandatory = True),
        "inputs": attr.label_keyed_string_dict(allow_files = True),
        "empty_dirs": attr.string_list(),
        "extension": attr.string(default = ".caf", values = [".caf", ".cafd"]),
        "caf_tool": attr.label(allow_single_file = True, executable = True, cfg = "exec", mandatory = True),
        "runner": attr.label(default = Label("//bazel:runner"), executable = True, cfg = "exec"),
    },
)

def _verify_impl(ctx):
    report = ctx.actions.declare_file(ctx.label.name + ".verified")
    ctx.actions.run(
        executable = ctx.executable.runner,
        tools = [ctx.attr.runner[DefaultInfo].files_to_run, ctx.executable.caf_tool],
        inputs = [ctx.file.artifact],
        outputs = [report],
        arguments = ["verify", ctx.executable.caf_tool.path, ctx.file.artifact.path, report.path],
        mnemonic = "CafVerify",
        execution_requirements = {tag: "1" for tag in ctx.attr.tags if tag in ["local", "no-remote", "no-remote-cache", "no-remote-exec"]},
        use_default_shell_env = False,
    )
    return [DefaultInfo(files = depset([ctx.file.artifact, report]))]

caf_verify = rule(
    implementation = _verify_impl,
    attrs = {
        "artifact": attr.label(allow_single_file = True, mandatory = True),
        "caf_tool": attr.label(allow_single_file = True, executable = True, cfg = "exec", mandatory = True),
        "runner": attr.label(default = Label("//bazel:runner"), executable = True, cfg = "exec"),
    },
)
