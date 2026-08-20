load("//tools:defs.bzl", "go_library", "go_test")

package(default_applicable_licenses = ["//:license"])

licenses(["notice"])

go_library(
    name = "pcisysfs",
    srcs = [
        "collect.go",
        "snapshot.go",
    ],
    visibility = ["//visibility:public"],
)

go_test(
    name = "pcisysfs_test",
    srcs = ["collect_test.go"],
    library = ":pcisysfs",
)
