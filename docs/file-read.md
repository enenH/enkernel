# NONOTIFY file reads (ABI 2)

`DFM_FILE_IOC_READ` and `dfm::read_file(dfm_file_io_req&)` replace the removed
PID/FD query ioctl. Ioctl slot 45 and feature bit 3 are retired. Capability
`DFM_CAP_FILE_READ_V2` occupies bit 6 and the request requires ABI version 2.
Old request layouts and modules are incompatible; there is no fallback.

- Default source: any absolute NUL-terminated path fitting `DFM_FILE_PATH_MAX`.
  Read path lookup follows symlinks in the caller's mount namespace.
- `DFM_FILE_READ_SOURCE_FD`: set PID/fd and leave path entirely zero. A locked,
  refcounted lookup pins that descriptor's `f_path` for the entire request.
  Read reopens this exact pinned path with NONOTIFY rather than following a
  procfs link or resolving a potentially replaced pathname. The original file
  description's cursor, flags and private state are not changed. Unlinked but
  still open files stay readable if the filesystem permits reopening them.
- `DFM_FILE_READ_INFO`: metadata only, size/buf/offset zero. Returns inode,
  device, mode, sampled position/size, maximum offset and source access bits.
  It does not perform a data read. FD INFO does not reopen the file.
- Data uses an explicit absolute offset and may return short/EOF success.
  No driver-specific read UID, file-type, inode-permission precheck or total
  byte-count ceiling is applied. This does not bypass intrinsic VFS/LSM or
  filesystem read/open errors. A write-only/O_PATH source is a locator, not an
  authorization constraint: access comes from the delegated driver and proxy
  credentials. Special files execute their actual open/read callbacks.
- Kernel allocation stays one page regardless of size. Reads yield between
  chunks and abort on signals. Integer overflow and user-range checks remain.
  Nonblocking open does not guarantee a filesystem/read callback cannot block.
- Negative ioctl status is an infrastructure/validation error. On status zero,
  check positive `out_errno`. On either error, discard the complete output:
  bytes copied by preceding chunks are not rolled back. Successful zero bytes
  means EOF or an explicitly zero-size request.
- NONOTIFY is set before open using the internal flag or native nonotify-open
  helper. Without the helper, reads return EOPNOTSUPP instead of a noisy open.
  Suppressed file events include OPEN/ACCESS/CLOSE (and relevant permission
  notifications). It does not suppress other tasks' operations, filesystem-
  specific side effects, audit or other observation mechanisms.
- Seek is private to callers: use metadata for SET/CUR/END; DATA/HOLE unsupported.
  Device/stream positioning may fail with ESPIPE according to source capabilities.

The existing write interface adopts the versioned struct but retains its
/data/adb leaf path and byte-count limit. CREATE/TRUNCATE remain unsupported.

Host regression: `python tests/run_file_read_host.py` exercises production
validation/open/read/cleanup at O0/O2. `dfm_file_read_check` is an optional
on-device fixture checking actual inotify, >4MiB reads, unlinked-FD pinning and
retired-ioctl rejection. Exit 77 is a skip, never a passing device test.
