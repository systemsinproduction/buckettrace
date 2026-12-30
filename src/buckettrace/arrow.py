"""Check writes made through pyarrow's own C++ S3 and GCS clients.

pandas uses these clients by default for ``read_parquet("s3://...")`` and ``to_parquet(...)``. They
talk HTTPS from C++, out of reach of the HTTP hooks. While the hooks are installed, pyarrow hands out
a filesystem that asks the active guards before every write and then calls the real client.
Reads work as before, but the number of requests they cause is unknown.
"""

from __future__ import annotations

import os
from collections.abc import Callable
from typing import Any
from urllib.parse import parse_qs, urlsplit

from buckettrace.callers import Caller, current_origin

LABEL = "pyarrow.fs"

# Raises when a guard blocks the write; otherwise returns a function that takes the error text, or "".
CheckWrite = Callable[..., Callable[[str], None]]

_REMOTE_CLASSES = {"S3FileSystem": "s3", "GcsFileSystem": "gcs"}
_REBUILD: dict[str, Any] = {}


def goes_through_proxy(endpoint: str, provider: str = "") -> bool:
    """True when buckettrace's own proxy sees, and counts, the requests of this client."""
    proxy = urlsplit(os.environ.get("BUCKETTRACE_PROXY_URL", "")).netloc
    if not endpoint and provider == "gcs":  # The only variable that Google's C++ client looks at
        endpoint = os.environ.get("CLOUD_STORAGE_EMULATOR_ENDPOINT", "")
    address = endpoint.split("://", 1)[-1].rstrip("/")
    return bool(proxy) and address == proxy


def rebuild(native: Any, provider: str, endpoint: str) -> Any:
    """Unpickle in another process; stays guarded when that process has the hooks."""
    wrap = _REBUILD.get("wrap")
    if wrap is None:
        import pyarrow.fs  # noqa: F401  # The import hook fills _REBUILD when hooks are active

        wrap = _REBUILD.get("wrap")
    return native if wrap is None else wrap(native, provider, endpoint)


def rebuild_handler(native: Any, provider: str, endpoint: str) -> Any:
    """Unpickle the handler alone, as inside a pickled ``pyarrow.dataset``."""
    if _REBUILD.get("handler") is None:
        from buckettrace.hooks import install_hooks

        install_hooks()  # They stay idle without a guard, but the handler class comes with them
        import pyarrow.fs  # noqa: F401
    return _REBUILD["handler"](native, provider, endpoint)


def install(
    fs_module: Any,
    check: CheckWrite,
    uncounted: Callable[[str], None],
    unguarded: Callable[[str, Any], None],
) -> None:
    """Replace the remote filesystem classes of ``pyarrow.fs`` with guarded ones."""
    native_types = {
        provider: getattr(fs_module, name)
        for name, provider in _REMOTE_CLASSES.items()
        if isinstance(getattr(fs_module, name, None), type)
    }
    if not native_types:
        return
    orig_base = fs_module.FileSystem
    orig_pyfs = fs_module.PyFileSystem

    class GuardedHandler(fs_module.FileSystemHandler):  # type: ignore[misc]
        def __init__(self, native: Any, provider: str, endpoint: str) -> None:
            self.native = native
            self.provider = provider
            self.endpoint = endpoint
            # pyarrow calls back from its own C++ threads, which have no Python stack to search
            self.opened_at: Caller | None = current_origin()

        def _uncounted(self) -> None:
            if not goes_through_proxy(self.endpoint, self.provider):
                uncounted(LABEL)

        def _write(self, operation: str, path: str, *, tree: bool = False) -> Callable[[str], None]:
            raw = str(path)
            if "\\" in raw.lstrip("/").partition("/")[0]:
                raw = raw.replace("\\", "/")
            bucket, _, key = raw.lstrip("/").partition("/")
            done = check(
                operation,
                self.provider,
                bucket,
                key,
                endpoint=self.endpoint,
                fallback_caller=self.opened_at,
                tree=tree,
            )
            self._uncounted()  # Only now: a blocked write sends no requests
            return done

        def _run(self, operation: str, path: str, call: Callable[[], Any], *, tree: bool = False) -> Any:
            done = self._write(operation, path, tree=tree)
            try:
                result = call()
            except Exception as exc:
                done(f"{type(exc).__name__}: {exc}")
                raise
            done("")
            return result

        def __reduce__(self) -> Any:
            return (rebuild_handler, (self.native, self.provider, self.endpoint))

        def __eq__(self, other: object) -> bool:
            return isinstance(other, GuardedHandler) and bool(self.native.equals(other.native))

        def __ne__(self, other: object) -> bool:
            return not self == other

        def get_type_name(self) -> str:
            return str(self.native.type_name)

        def normalize_path(self, path: str) -> Any:
            return self.native.normalize_path(path)

        def get_file_info(self, paths: Any) -> Any:
            self._uncounted()
            return self.native.get_file_info(paths)

        def get_file_info_selector(self, selector: Any) -> Any:
            self._uncounted()
            return self.native.get_file_info(selector)

        def open_input_stream(self, path: str) -> Any:
            self._uncounted()
            return self.native.open_input_stream(path, compression=None)

        def open_input_file(self, path: str) -> Any:
            self._uncounted()
            return self.native.open_input_file(path)

        def create_dir(self, path: str, recursive: bool) -> None:
            folder = f"{str(path).rstrip('/')}/"
            self._run("PUT", folder, lambda: self.native.create_dir(path, recursive=recursive))

        def delete_dir(self, path: str) -> None:
            self._run("DELETE", path, lambda: self.native.delete_dir(path), tree=True)

        def delete_dir_contents(self, path: str, missing_dir_ok: bool = False) -> None:
            self._run(
                "DELETE",
                path,
                lambda: self.native.delete_dir_contents(path, missing_dir_ok=missing_dir_ok),
                tree=True,
            )

        def delete_root_dir_contents(self) -> None:
            self._run(
                "DELETE",
                "",
                lambda: self.native.delete_dir_contents("/", accept_root_dir=True),
                tree=True,
            )

        def delete_file(self, path: str) -> None:
            self._run("DELETE", path, lambda: self.native.delete_file(path))

        def move(self, src: str, dest: str) -> None:
            both = [self._write("DELETE", src), self._write("COPY", dest)]
            error = ""
            try:
                self.native.move(src, dest)
            except Exception as exc:
                error = f"{type(exc).__name__}: {exc}"
                raise
            finally:
                for done in both:
                    done(error)

        def copy_file(self, src: str, dest: str) -> None:
            self._run("COPY", dest, lambda: self.native.copy_file(src, dest))

        def open_output_stream(self, path: str, metadata: Any) -> Any:
            return self._run(
                "PUT",
                path,
                lambda: self.native.open_output_stream(path, compression=None, metadata=metadata),
            )

        def open_append_stream(self, path: str, metadata: Any) -> Any:
            return self._run(
                "PUT",
                path,
                lambda: self.native.open_append_stream(path, compression=None, metadata=metadata),
            )

    class GuardedFileSystem(orig_pyfs):  # type: ignore[misc,valid-type]
        @property
        def type_name(self) -> str:
            return str(self.handler.native.type_name)

        def __getattr__(self, name: str) -> Any:
            if name.startswith("__") or name == "handler":
                raise AttributeError(name)
            return getattr(self.handler.native, name)  # For example S3FileSystem.region

        def __reduce__(self) -> Any:
            handler = self.handler
            return (rebuild, (handler.native, handler.provider, handler.endpoint))

    GuardedFileSystem.__qualname__ = "GuardedFileSystem"

    def wrap(native: Any, provider: str, endpoint: str = "") -> Any:
        return GuardedFileSystem(GuardedHandler(native, provider, endpoint))

    def from_uri(uri: Any) -> Any:
        """Create a filesystem and the path in it from a URI like ``s3://bucket/key``."""
        native, path = orig_base.from_uri(uri)
        for provider, cls in native_types.items():
            if isinstance(native, cls):
                query = parse_qs(urlsplit(str(uri)).query)
                endpoint = query.get("endpoint_override", [""])[0]
                if provider == "s3" and not endpoint:
                    # pyarrow honours these for s3:// URLs, but not for S3FileSystem()
                    endpoint = (
                        os.environ.get("AWS_ENDPOINT_URL_S3") or os.environ.get("AWS_ENDPOINT_URL") or ""
                    )
                return (wrap(native, provider, endpoint), path)
        return (native, path)

    def make_class(name: str, provider: str, native_cls: Any) -> Any:
        """``provider`` is empty for local filesystems, which only get the checked ``from_uri``."""
        class Meta(type(native_cls)):  # type: ignore[misc]
            def __call__(cls, *args: Any, **kwargs: Any) -> Any:
                if not provider:
                    return native_cls(*args, **kwargs) if cls is guarded else super().__call__(*args, **kwargs)
                if cls is not guarded:
                    # A user's own subclass keeps its behaviour, so report it instead of wrapping it
                    own = super().__call__(*args, **kwargs)
                    unguarded(f"pyarrow.fs ({cls.__name__})", own)
                    return own
                endpoint = str(kwargs.get("endpoint_override") or "")
                return wrap(native_cls(*args, **kwargs), provider, endpoint)

            def __instancecheck__(cls, obj: Any) -> bool:
                if cls is not guarded:
                    return type.__instancecheck__(cls, obj)
                # dataset.filesystem comes back from C++ as a plain PyFileSystem around our handler
                if isinstance(obj, orig_pyfs) and isinstance(obj.handler, GuardedHandler):
                    return isinstance(obj.handler.native, native_cls)
                return isinstance(obj, native_cls)

            def __subclasscheck__(cls, sub: Any) -> bool:
                return issubclass(sub, native_cls) if cls is guarded else type.__subclasscheck__(cls, sub)

        members = {
            "__doc__": native_cls.__doc__,
            "__module__": "pyarrow.fs",
            "from_uri": staticmethod(from_uri),  # Inherited by every filesystem class
        }
        guarded = Meta(name, (native_cls,), members)
        return guarded

    class BaseMeta(type(orig_base)):  # type: ignore[misc]
        def __instancecheck__(cls, obj: Any) -> bool:
            return isinstance(obj, orig_base) if cls is GuardedBase else type.__instancecheck__(cls, obj)

        def __subclasscheck__(cls, sub: Any) -> bool:
            return issubclass(sub, orig_base) if cls is GuardedBase else type.__subclasscheck__(cls, sub)

    class GuardedBase(orig_base, metaclass=BaseMeta):  # type: ignore[misc,valid-type]
        pass

    GuardedBase.from_uri = staticmethod(from_uri)  # type: ignore[attr-defined]
    GuardedBase.__name__ = GuardedBase.__qualname__ = "FileSystem"
    GuardedBase.__module__ = "pyarrow.fs"

    fs_module.FileSystem = GuardedBase
    for name, provider in _REMOTE_CLASSES.items():
        if provider in native_types:
            setattr(fs_module, name, make_class(name, provider, native_types[provider]))
    # Each of the others, such as LocalFileSystem, has a ``from_uri`` that opens a client of any kind
    for name, cls in list(vars(fs_module).items()):
        if name not in {"FileSystem", *_REMOTE_CLASSES} and isinstance(cls, type) and issubclass(cls, orig_base):
            try:
                setattr(fs_module, name, make_class(name, "", cls))
            except TypeError:
                continue  # A class that nobody may derive from
    _REBUILD["wrap"] = wrap
    _REBUILD["handler"] = GuardedHandler
