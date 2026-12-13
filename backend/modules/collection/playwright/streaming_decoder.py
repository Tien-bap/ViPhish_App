"""Incremental, output-bounded HTTP content decoder for the P2 experiment."""
from __future__ import annotations

from collections.abc import Iterator
import zlib


class StreamingDecodeError(ValueError):
    """Unsupported, malformed, incomplete, or over-budget entity body."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


def normalize_content_encoding(values: list[str]) -> str:
    """Accept exactly one supported coding; reject stacked/duplicate headers."""
    if not values:
        return "identity"
    if len(values) != 1:
        raise StreamingDecodeError("unsupported content encoding")
    parts = [part.strip().lower() for part in values[0].split(",")]
    if len(parts) != 1:
        raise StreamingDecodeError("unsupported content encoding")
    coding = parts[0]
    if coding in ("", "identity", "gzip", "deflate"):
        return "identity" if coding == "" else coding
    raise StreamingDecodeError("unsupported content encoding")


def _has_zlib_header(prefix: bytes) -> bool:
    """Recognize RFC 1950 framing without buffering beyond the first 2 bytes."""
    if len(prefix) != 2:
        return False
    cmf, flg = prefix
    return ((cmf & 0x0F) == 8 and (cmf >> 4) <= 7
            and ((cmf << 8) | flg) % 31 == 0)


class StreamingEntityDecoder:
    """Yield decoded chunks while enforcing encoded and decoded resource caps.

    Deflate uses RFC 1950 header detection to select zlib-wrapped or raw RFC
    1951 framing before decoding. If the first two bytes look like a valid
    zlib header but the stream later fails, it is rejected; the decoder never
    retries by replaying an already-consumed large body.
    """

    OUTPUT_CHUNK_BYTES = 64 * 1024

    def __init__(self, coding: str, *, max_input_bytes: int, max_output_bytes: int):
        if max_input_bytes < 0 or max_output_bytes < 0:
            raise ValueError("byte limits must be non-negative")
        if coding not in {"identity", "gzip", "deflate"}:
            raise StreamingDecodeError("unsupported content encoding")
        self.coding = coding
        self.max_input_bytes = max_input_bytes
        self.max_output_bytes = max_output_bytes
        self.input_bytes = 0
        self.output_bytes = 0
        self._decoder: zlib.Decompress | None = None
        self._deflate_prefix = bytearray()
        self._gzip_member_seen = False
        if coding == "gzip":
            self._decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)
        elif coding == "deflate":
            # Choose framing only after the complete two-byte prefix arrives.
            self._decoder = None

    def feed(self, chunk: bytes, *, page_output_remaining: int) -> Iterator[bytes]:
        if not chunk:
            return
        self.input_bytes += len(chunk)
        if self.input_bytes > self.max_input_bytes:
            raise StreamingDecodeError("encoded resource byte limit exceeded")

        if self.coding == "identity":
            yield from self._bounded_output(chunk, page_output_remaining)
            return

        pending = chunk
        if self.coding == "deflate" and self._decoder is None:
            need = 2 - len(self._deflate_prefix)
            self._deflate_prefix.extend(pending[:need])
            pending = pending[need:]
            if len(self._deflate_prefix) < 2:
                return
            prefix = bytes(self._deflate_prefix)
            self._deflate_prefix.clear()
            wbits = zlib.MAX_WBITS if _has_zlib_header(prefix) else -zlib.MAX_WBITS
            self._decoder = zlib.decompressobj(wbits)
            pending = prefix + pending

        if self.coding == "gzip" and self._decoder is not None and self._decoder.eof:
            # A later network chunk may begin the next concatenated gzip member.
            self._decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)
        elif self.coding == "deflate" and self._decoder is not None and self._decoder.eof:
            raise StreamingDecodeError("trailing bytes after deflate stream")

        yield from self._decompress_pending(pending, page_output_remaining)

    def _bounded_output(self, data: bytes, page_output_remaining: int) -> Iterator[bytes]:
        allowed = min(self.max_output_bytes - self.output_bytes, page_output_remaining)
        if len(data) > allowed:
            reason = "decoded page byte limit exceeded" if page_output_remaining < self.max_output_bytes - self.output_bytes else "decoded resource byte limit exceeded"
            raise StreamingDecodeError(reason)
        if data:
            self.output_bytes += len(data)
            yield data

    def _decompress_pending(self, data: bytes, page_output_remaining: int) -> Iterator[bytes]:
        pending = data
        page_remaining = page_output_remaining
        while pending:
            decoder = self._decoder
            if decoder is None:
                raise StreamingDecodeError("deflate framing was not selected")
            resource_remaining = self.max_output_bytes - self.output_bytes
            allowed = min(resource_remaining, page_remaining)
            piece = b""
            try:
                piece = decoder.decompress(
                    pending, min(self.OUTPUT_CHUNK_BYTES, allowed) + 1)
            except zlib.error as exc:
                raise StreamingDecodeError("invalid compressed response") from exc

            if len(piece) > allowed:
                reason = "decoded page byte limit exceeded" if page_remaining <= resource_remaining else "decoded resource byte limit exceeded"
                raise StreamingDecodeError(reason)
            if piece:
                self.output_bytes += len(piece)
                page_remaining -= len(piece)
                yield piece

            if decoder.eof:
                trailing = decoder.unused_data
                if trailing:
                    if self.coding != "gzip":
                        raise StreamingDecodeError("trailing bytes after deflate stream")
                    self._gzip_member_seen = True
                    self._decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)
                    pending = trailing
                    continue
                self._gzip_member_seen = self.coding == "gzip"
                pending = b""
                continue

            tail = decoder.unconsumed_tail
            if tail:
                if tail == pending and not piece:
                    raise StreamingDecodeError("decoder made no progress")
                pending = tail
            else:
                pending = b""

    def finish(self, *, page_output_remaining: int) -> None:
        if self.coding == "identity":
            return
        if self.coding == "deflate" and self._decoder is None:
            raise StreamingDecodeError("truncated compressed response")
        if self._decoder is None or not self._decoder.eof:
            raise StreamingDecodeError("truncated compressed response")
        # zlib reports eof only after the checksum/trailer has been consumed.
        # All output is drained during feed(); flush() is intentionally avoided
        # because its length argument is only an allocation hint, not a cap.
        if self.coding == "gzip" and not self._gzip_member_seen:
            raise StreamingDecodeError("truncated compressed response")
        if page_output_remaining < 0:
            raise StreamingDecodeError("decoded page byte limit exceeded")
