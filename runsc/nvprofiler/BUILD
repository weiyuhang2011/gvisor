load("//tools:defs.bzl", "go_library", "go_test")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_library(
    name = "nvprofiler",
    srcs = [
        "confine.go",
        "driver.go",
        "driver_unsafe.go",
        "filter.go",
        "filter_amd64.go",
        "filter_arm64.go",
        "nvprofiler.go",
    ],
    visibility = ["//runsc:__subpackages__"],
    deps = [
        "//pkg/abi/linux",
        "//pkg/abi/nvgpu",
        "//pkg/seccomp",
        "//pkg/sentry/devices/nvproxy/nvprofiling",
        "@org_golang_x_sys//unix:go_default_library",
    ],
)

go_test(
    name = "nvprofiler_test",
    size = "small",
    srcs = ["nvprofiler_test.go"],
    embed = [":nvprofiler"],
    deps = [
        "//pkg/abi/nvgpu",
        "//pkg/seccomp",
        "//pkg/sentry/devices/nvproxy/nvprofiling",
        "@org_golang_x_sys//unix:go_default_library",
    ],
)
