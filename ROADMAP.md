# Roadmap

## 0.3.1 stabilization (in progress)

- Reduce sensitive data in connector errors and refuse redirected report destinations.
- Test malformed inputs, replay after backend failure, and large process inventories.
- Compare native and Docker findings on the same exports.
- Verify representative Windows 10, Windows 11 and Windows Server captures independently. Record the OS build and symbol availability for each run.
- Review [publication readiness](docs/readiness.md) before changing any visibility.

## Future investigation work

- Expose the confidence of individual joins across process lifetimes.
- Explore process relationships across multiple captures from the same host.
- Measure memory use with large, heterogeneous handles, DLL and network exports.

These are planning goals. See the [changelog](CHANGELOG.md) for shipped behavior.
