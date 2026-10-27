load("//tools:defs.bzl", "go_library", "go_test")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_library(
    name = "hostmm",
    srcs = [
        "cgroup.go",
        "hostmm.go",
        "membarrier.go",
        "mlock.go",
        "mseal_unsafe.go",
    ],
    importpath = "gvisor.dev/gvisor/pkg/sentry/hostmm",
    visibility = ["//pkg/sentry:internal"],
    deps = [
        "//pkg/abi/linux",
        "//pkg/eventfd",
        "//pkg/hostarch",
        "//pkg/log",
        "@org_golang_x_sys//unix:go_default_library",
    ],
)

go_test(
    name = "hostmm_test",
    size = "small",
    srcs = [
        "mlock_test.go",
        "mseal_test.go",
    ],
    embed = [":hostmm"],
    deps = ["@org_golang_x_sys//unix:go_default_library"],
)
