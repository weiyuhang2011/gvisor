load("//tools:defs.bzl", "go_binary")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_binary(
    name = "runsc-nvprofiler",
    srcs = ["main.go"],
    noasan = True,
    pure = True,
    visibility = [
        "//:sandbox",
    ],
    x_defs = {"gvisor.dev/gvisor/runsc/version.version": "{STABLE_VERSION}"},
    deps = [
        "//runsc/gvisorbinaries",
        "//runsc/nvprofiler",
    ],
)
