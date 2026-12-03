using System.Collections.Concurrent;

public sealed record CallEntry(
    long Id, DateTime Timestamp, string Method, string Path, int Status, long DurationMs,
    string? Request, string? Response);

// In-memory ring buffer of the latest API calls, shown in the home page.
public sealed class CallLog
{
    private const int Capacity = 500;
    private readonly ConcurrentQueue<CallEntry> _entries = new();
    private long _lastId;

    public void Add(Func<long, CallEntry> create)
    {
        _entries.Enqueue(create(Interlocked.Increment(ref _lastId)));
        while (_entries.Count > Capacity) _entries.TryDequeue(out _);
    }

    public IReadOnlyList<CallEntry> Since(long afterId) => _entries.Where(e => e.Id > afterId).ToList();

    public void Clear() => _entries.Clear();
}
