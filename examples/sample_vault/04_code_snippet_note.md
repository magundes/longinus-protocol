# Code Snippet Note (Synthetic)

Legitimate source code stays readable after sanitization.

```python
def retry_delays(attempts: int, base_seconds: float = 0.5) -> list[float]:
    """Exponential backoff helper for queue consumers."""
    return [base_seconds * (2 ** i) for i in range(attempts)]
```

```json
{
  "queue": "orders",
  "max_attempts": 5,
  "backoff": "exponential",
  "version": "1.2.3"
}
```
