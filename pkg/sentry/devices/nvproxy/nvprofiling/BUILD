load("//tools:defs.bzl", "go_library", "go_test")

package(default_applicable_licenses = ["//:license"])

licenses(["notice"])

go_library(
    name = "nvprofiling",
    srcs = ["nvprofiling.go"],
    importpath = "gvisor.dev/gvisor/pkg/sentry/devices/nvproxy/nvprofiling",
    visibility = ["//pkg/sentry:internal"],
)

go_test(
    name = "nvprofiling_test",
    size = "small",
    srcs = ["nvprofiling_test.go"],
    embed = [":nvprofiling"],
)
