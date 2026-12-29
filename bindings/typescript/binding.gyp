{
  "targets": [
    {
      "target_name": "dds_verified_napi",
      "sources": ["native/addon.c"],
      "include_dirs": ["../../crates/dds-ffi/include"],
      "libraries": [
        "-L<(module_root_dir)/../../target/release",
        "-Wl,-rpath,'$$ORIGIN/../../../../target/release'",
        "-ldds_ffi"
      ],
      "cflags": ["-std=c17", "-Wall", "-Wextra", "-Werror"]
    }
  ]
}
