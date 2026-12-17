# Contributing

Issues and pull requests are welcome.

- Keep to the standard library; skylark has no dependencies and should
  stay that way.
- Run `go test -race ./...` and `golangci-lint run` before opening a pull
  request.
- New detections are the most useful contribution. A finding needs an
  entry in `internal/air/catalog.go` that says why it matters and what to
  do, a rule in the engine, and a test in `air_test.go` that builds the
  frames with `internal/dot11` and `internal/radiotap`.
- A finding that is wrong is the next most useful report. Paste the output
  of `skylark audit -format markdown`, or a small capture with anything
  private replaced: network names, and MAC addresses swapped for the
  documentation range 00:00:5e:00:53:xx, keep it shareable.
- The demo air is built by hand in `internal/demo`; a new attack belongs
  there with an expectation in `demo_test.go`.
- The panel is plain HTML, CSS and JavaScript under `internal/server/ui`.
  The content security policy forbids inline scripts and styles, including
  `style` attributes in markup.
- Commit messages follow [Conventional Commits](https://www.conventionalcommits.org/).
