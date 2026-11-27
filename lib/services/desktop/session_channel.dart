import 'dart:async';
import 'dart:convert';
import 'dart:io';

/// An error the session answered with, or a transport failure.
class SessionException implements Exception {
  final String message;
  const SessionException(this.message);

  @override
  String toString() => message;
}

/// NDJSON over a Unix socket, as bpb-session speaks it:
///
///   → {"id":1,"method":"start","args":{…}}
///   ← {"id":1,"result":…} or {"id":1,"error":"…"}
///   ← {"event":"state","data":{…}}
///   ← {"event":"scanner","data":"…"}
///
/// A closed socket fails every pending request. Connecting is the caller's job, which
/// keeps this class testable with a [ServerSocket].
class SessionChannel {
  final Socket _socket;
  final Duration defaultTimeout;
  final _events = StreamController<Map<String, dynamic>>.broadcast();
  final _pending = <int, Completer<Object?>>{};
  late final StreamSubscription<String> _lines;
  Future<void> _writes = Future.value();
  int _nextId = 0;
  bool _closed = false;

  SessionChannel(
    this._socket, {
    this.defaultTimeout = const Duration(seconds: 30),
  }) {
    _lines = _socket
        .cast<List<int>>()
        .transform(utf8.decoder)
        .transform(const LineSplitter())
        .listen(_onLine, onDone: _onClosed, onError: (_) => _onClosed());
  }

  /// Events from bpb-session: `{event: "state"|"scanner", data: …}`.
  Stream<Map<String, dynamic>> get events => _events.stream;

  Future<Object?> request(
    String method, [
    Map<String, dynamic>? args,
    Duration? timeout,
  ]) async {
    if (_closed) throw const SessionException('bpb-session is not running');
    final id = ++_nextId;
    final completer = Completer<Object?>();
    _pending[id] = completer;
    try {
      final line =
          '${jsonEncode({'id': id, 'method': method, 'args': ?args})}\n';
      // IOSink.flush() cannot run twice at once. Queue writes so concurrent
      // requests do not throw "StreamSink is bound to a stream".
      final sending = _writes.then((_) async {
        _socket.write(line);
        await _socket.flush();
      });
      _writes = sending.catchError((_) {});
      await sending;
    } catch (e) {
      _pending.remove(id);
      throw SessionException('Cannot talk to bpb-session: $e');
    }
    try {
      return await completer.future.timeout(timeout ?? defaultTimeout);
    } on TimeoutException {
      throw SessionException('bpb-session did not answer $method in time');
    } finally {
      _pending.remove(id);
    }
  }

  void _onLine(String line) {
    if (line.trim().isEmpty) return;
    final Object? decoded;
    try {
      decoded = jsonDecode(line);
    } on FormatException {
      return; // A log line on the socket: ignore it, not a protocol message.
    }
    if (decoded is! Map) return;
    final message = Map<String, dynamic>.from(decoded);
    if (message['event'] != null) {
      if (!_events.isClosed) _events.add(message);
      return;
    }
    final id = (message['id'] as num?)?.toInt();
    final completer = id == null ? null : _pending[id];
    if (completer == null || completer.isCompleted) return;
    final error = message['error'];
    if (error != null) {
      completer.completeError(SessionException('$error'));
    } else {
      completer.complete(message['result']);
    }
  }

  void _onClosed() {
    if (_closed) return;
    _closed = true;
    for (final completer in _pending.values) {
      if (!completer.isCompleted) {
        completer.completeError(
          const SessionException('bpb-session stopped unexpectedly'),
        );
      }
    }
    _pending.clear();
    if (!_events.isClosed) _events.close();
  }

  bool get isClosed => _closed;

  Future<void> close() async {
    _onClosed();
    await _lines.cancel();
    await _socket.close();
  }
}
