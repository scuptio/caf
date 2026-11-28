"""Keep the WASM target platform local to this component, not host tools."""

# In rules_rust 0.65.0, :wasm32 is a platform; the full target triple
# names a config_setting used by select(), not a platform.
def _wasm_transition_impl(settings, attr):
    return {
        "//command_line_option:platforms": ["@rules_rust//rust/platform:wasm32"],
        "//command_line_option:compilation_mode": "opt",
    }

_wasm_transition = transition(
    implementation = _wasm_transition_impl,
    inputs = [],
    outputs = ["//command_line_option:platforms", "//command_line_option:compilation_mode"],
)

def _wasm_impl(ctx):
    return [DefaultInfo(files = ctx.attr.actual[0][DefaultInfo].files)]

wasm_component = rule(
    implementation = _wasm_impl,
    attrs = {
        "actual": attr.label(cfg = _wasm_transition, mandatory = True),
        "_allowlist_function_transition": attr.label(default = "@bazel_tools//tools/allowlists/function_transition_allowlist"),
    },
)
