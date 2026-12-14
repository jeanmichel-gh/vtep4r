# CLAUDE.md

A guide for AI agents working on vtep4r. Read it before changing
anything.

## What this is

vtep4r is a pure Ruby library to build, parse and speak VXLAN
(RFC 7348). It is used to script VTEPs for testing and research, in the
same way bgp4r scripts BGP peers. Its runtime gems are `logger`, which
ships with Ruby, and datalink-socket, the owner's layer 2 library.

**The name.** A VTEP is a "VXLAN Tunnel End Point", RFC 7348
section 1.1: "An entity that originates and/or terminates VXLAN
tunnels". The V is VXLAN's, not "virtual". The repository is named
for that role, which `vtep4rd` plays, with the `4r` of bgp4r and
isis4r. The library's namespace is `VXLAN::`. vtep4rd now carries
EVPN over MPLS and SRv6 as well, so the role outgrew VXLAN; RFC 8365
section 5.1 calls it an NVE, a Network Virtualization Edge, of which a
VTEP is one kind.

Programs are built on the library, as in bgp4r:

| Program | What it is |
| --- | --- |
| `vtep4rd` | a VTEP: bridge domains, MAC tables, flood lists. It answers its state and takes orders |
| `vtep4r-sim` | an injector and fault source. It sends what it is told and keeps no MAC table |
| `vtep4r-cli` | `vtep4rd`'s client, over its socket |
| `vtep4r` | the umbrella: `sim`, `capture`, `version` |

It is one of the owner's routing repositories, with bgp4r, ospfv2, isis
and datalink-socket. routescope, the web console for their labs, reads
both programs. bgp4rd will drive `vtep4rd` for EVPN (bgp4r's P5).

The plan is routescope `docs/design/evpn-vxlan-lab.md`. This
repository's own design is `docs/design/vtep4r.md`.

**Status: design approved, 2026-11-17.** Step 1 is done in
datalink-socket (#7). Step 2, the skeleton with `Header` and `Packet`,
is this repository's first code.

**bgp4r is the model.** Its CLAUDE.md, `docs/building-objects.md`,
`docs/protocol-testing.md` and `docs/daemon.md` are the long form of
the rules below. When this file does not say, do what bgp4r does.

## Layout

Built so far: the entry point, `version.rb`, `header.rb`, `packet.rb`,
`validation.rb`, `fault.rb`, `gen.rb` and `gen/vary.rb`, `vtep.rb` and `vtep/` (`actions.rb`,
`mac_table.rb`, `bridge_domain.rb`, `forwarder.rb`, `switch.rb`,
`ports.rb`, `tunnel.rb`, `transport.rb`, `stack.rb`, `srv6_edge.rb`), `mpls.rb` and `mpls/` (`label.rb`,
`control_word.rb`, `packet.rb`, `validation.rb`, `fault.rb`),
`logging.rb`, `daemon/` (`config.rb`,
`vtepd.rb`, `events.rb`, `api.rb`, `client.rb`, `cli.rb`,
`server.rb`), `sim/` (`config.rb`, `injector.rb`, `http.rb`,
`server.rb`), `capture.rb` and `capture/field.rb`, `exe/vtep4rd`,
`exe/vtep4r-cli`, `exe/vtep4r-sim` and `exe/vtep4r`, the
unit tier, eight functional tests, the lab tier (`test/lab/`: `lab_net.rb`,
`kernel_test.rb`, `vlan_test.rb`, `fault_matrix.rb`, `fault_matrix_test.rb`,
`mpls_test.rb` and `srv6_test.rb`), the
generated `docs/fault-matrix.md`,
the `Dockerfile`, the RFCs in `specs/` (7348; 3031, 3032, 4182, 4385,
7432 and 8365 for MPLS; 8200, 8986 and 9252 for SRv6) and one capture in
`test/fixtures/`. The rest is planned.

```
vtep4r.rb                entry point, requires everything
vxlan/version.rb         VXLAN::VERSION, the one place for it
vxlan/header.rb          the 8-octet VXLAN header
vxlan/packet.rb          a header and its inner Ethernet frame, kept as octets
vxlan/logging.rb         the injected logger, log(level, message)
vxlan/validation.rb      every receive-side rule, with its RFC section
vxlan/fault.rb           the fault catalog, VXLAN::Fault::CATALOG
vxlan/mpls/              EVPN over MPLS: label stack entry, control word, packet,
                         validation, faults (docs/mpls.md)
vxlan/gen.rb, gen/       traffic generation: a spec in, frames out
vxlan/vtep/              the VTEP: bridge domain, MAC table, forwarder
vxlan/daemon/            vtep4rd: config, socket server, method table
vxlan/sim/               vtep4r-sim: the injector and its HTTP API
vxlan/capture.rb         vtep4r capture: tcpdump's packets as JSON lines (docs/capture.md)
vxlan/capture/field.rb   a capture's fields, and the inner frame by datalink-socket
exe/                     vtep4rd, vtep4r-sim, vtep4r-cli, vtep4r
test/unit/               one file per source file, no privileges
test/functional/         whole programs in one process, in-memory edges
test/lab/                against the kernel's VXLAN and FRR
test/support/            what several tests share: capture_check.rb
test/fixtures/           captures: kernel-vxlan.pcap, the kernel's VXLAN on Linux 7.0
specs/                   the RFCs, as text, to cite from
docs/                    one guide per feature; docs/design/ for specs
```

## Conventions

- **Building and encoding are never validated, and that is a feature.**
  This library is for negative testing. It must put on the wire any
  flags octet, any reserved bits, any VNI, any inner frame, so a real
  VTEP can be watched handling them. Never add a check to a
  constructor, to `encode` or to `to_hash` that refuses something
  merely invalid.
  - Validation lives in one place, `vxlan/validation.rb`, and runs only
    on what was received. It reports findings through `errors`, each
    with its RFC section. It raises only under the `:strict` receive
    policy.
  - A constructor may refuse only what it cannot represent at all, such
    as a VNI above 24 bits, since the alternative is silently sending
    another value. Wire bytes stay open.
- **Keep what you cannot read, and write it back.** A header parsed
  from the wire keeps every bit, and its hash adds `flags`, `reserved1`
  or `reserved2` only when that field is not its default, so an
  ordinary header hashes as `{ vni: 100 }`. A packet keeps its inner
  frame as the octets that came and parses them only on demand; fewer
  octets than a header are kept whole as `short`. `encode` gives back
  what arrived, byte for byte.
  Echoing a reserved field is intended: bgp4r's owner confirmed it on
  2026-10-29, for the same reason as the first bullet.
- **The receiver ignores what RFC 7348 says to ignore.** Section 5 says
  the R bits and reserved fields are "set to zero on transmission and
  ignored on receipt". `vtep4rd` does that. Kernel 7.0 drops them
  (routescope's trial, 2026-11-17), so that is a row of the fault
  matrix, not a rule to copy.
- **Every class is built three ways:** from field values, from a hash,
  and from its wire bytes. Most also take another instance. `encode`
  returns wire bytes. `to_hash` returns a hash that round trips through
  `new`. `to_s` returns the human form. bgp4r's
  `docs/building-objects.md` is the guide.
  - **A String is always wire bytes here.** No field of a `Header` or a
    `Packet` is a String, so a String argument can only be octets.
    vtep4r therefore has no mark on packed strings and does not patch
    `Array#pack`, where bgp4r does. Keep it that way: a class whose
    field is a String takes it as a keyword in a hash.
  - **A constructor does not consume its String.** It reads with
    `byteslice`, never `slice!`, so the caller's octets are unchanged.
- **Tests check round trips:** build, encode, parse back, compare. Use
  real hex captures, from tcpdump or Wireshark, where there is one. One
  test file per source file, with the same name and `_test.rb`.
- **A working round trip needs a test.** If `Klass.new(obj.to_hash)`
  gives back `obj`'s bytes, its test file asserts it.
- **A log line goes through `log(level, message)`**, from
  `VXLAN::Logging`, with a settable logger that is a plain callable
  `->(level, message)`. Two VTEPs in one process then log apart.
- **Two programs, not one.** `vtep4rd` answers and acts as a VTEP.
  `vtep4r-sim` injects. A node that does both has state no reader can
  trust in the middle of a scenario (bgp4r `docs/daemon.md`). The sim
  refuses the keys that would make it forward or learn.
- **Every number routescope shows is reachable with one command**, and
  every action routescope takes is a command too.
- **The forwarding decision is a pure function.** A frame or a packet
  goes in, and a list of actions comes out. Sockets, threads and clocks
  are at the edges, and a test swaps each for an in-memory stand-in.
- **The thread that reads a port must not block.** Work that can be
  slow goes to a worker, as bgp4r's RIB work does.
- **Runtime gems:** `logger` and datalink-socket, nothing else. No JSON
  gem, no web framework, no event machine. The socket server is
  `UNIXServer` with one thread per client. Before requiring a standard
  library, check that it is still a default gem.
- Do not redefine methods of standard library classes.
- Do not mutate string literals. CI runs with
  `--enable-frozen-string-literal`. An octet buffer is `String.new`,
  which is binary, never `+''`.
- Two space indent.
- A new Ruby file or Dockerfile starts with the GPL header from bgp4r's
  `bgp/observable.rb`, with `Copyright 2026 Jean-Michel Esnault.` and
  "This file is part of VTEP4R". The license for now is GPL 3 or
  later. The owner's rule (2026-11-17): a new repository takes the more
  restrictive license, and licenses across the repositories are
  reviewed together at the end. bgp4r itself is dual: GPL, or the
  conditions in its `LICENSE.txt`.

## Other daemons are for interop

The kernel's VXLAN and FRR are what vtep4r is tested against, in the
fault matrix and in routescope's labs. They do not replace it.

## Interop in stages, and receive policies

routescope's `docs/design/protocol-conventions.md`, amendments 1 and 2
(approved 2026-12-08, routescope #519), hold in every protocol
repository:

- **Wire interop while a feature is built.** One small required test
  in `test/interop`: each side originates the feature's information
  where it supports it, and each reads the other's. LSDB entries for
  OSPF and IS-IS; routes and attributes for BGP; the session and its
  negotiated detection time for BFD; frames both ways against the
  kernel's VTEP for VXLAN. The feature's spec says which case applies:
  a peer implements it in a release (this test); no peer does (a
  wire-format test against the RFC's encoding instead, peer interop
  recorded as unverified); or nothing changes on the wire (no new wire
  test).
- **Correctness from our own tests**: the catalog, the test tiers, our
  own router in namespaces. FRR is not the reference.
- **The required gate.** Every interop test already in CI stays. A
  feature that claims mixed-vendor forwarding or failover has one
  required test of that claim.
- **FRR's behaviour last.** FRR as the router under test, and the
  fault matrix's peer columns, run only when the feature's spec selects
  them, as its last step. The matrix marks each peer column run,
  deferred or skipped; our own receiver's column is required. What
  this finds in FRR is recorded, not chased.
- **What ran is recorded**: each CI job prints the digest of each FRR
  image it pulls and the version of native FRR. Images stay named by
  tag; one is pinned by digest only if a printed digest shows its tag
  moved.
- **Receive policies** keep decoding, a finding's disposition and
  permission to change state apart. `:rfc` and `:lenient` change
  protocol state the same way; `:lenient` only logs and captures more.
  `:strict` escalates a finding only where its rule allows a choice
  (RFC 7606 section 3 fixes the action for some BGP attributes).

## Running tests

Ruby 3.3, 3.4 and 4.0, with test-unit. CI runs the unit tier twice,
the second time with `--enable-frozen-string-literal`.

```sh
BUNDLE_PATH=~/.cache/bundle-vtep4r bundle install   # outside the repo
BUNDLE_PATH=~/.cache/bundle-vtep4r bundle exec ruby test/run_unit.rb
```

datalink-socket is not on RubyGems yet, so the Gemfile takes it from its
repository. Without Bundler, point `DATALINK_LIB` at a checkout's
`lib/`:

```sh
DATALINK_LIB=~/datalink-socket/lib ruby test/run_unit.rb
DATALINK_LIB=~/datalink-socket/lib ruby -I. -I$DATALINK_LIB test/unit/header_test.rb
```

Check the test count against `grep -c 'def test_'`: a test defined twice
in one class, or after `private`, never runs and nothing says so.

The functional tier runs whole programs, threads and all, in one
process: hosts on datalink-socket's loopback wires and VTEPs on an
in-memory tunnel. No root. CI runs each file:

```sh
DATALINK_LIB=~/datalink-socket/lib ruby -I. test/functional/two_vteps_test.rb
DATALINK_LIB=~/datalink-socket/lib ruby -I. test/functional/api_socket_test.rb
DATALINK_LIB=~/datalink-socket/lib ruby -I. test/functional/programs_test.rb
DATALINK_LIB=~/datalink-socket/lib ruby -I. test/functional/events_stream_test.rb
DATALINK_LIB=~/datalink-socket/lib ruby -I. test/functional/sim_test.rb
DATALINK_LIB=~/datalink-socket/lib ruby -I. test/functional/sim_program_test.rb
DATALINK_LIB=~/datalink-socket/lib ruby -I. test/functional/mpls_two_pes_test.rb
DATALINK_LIB=~/datalink-socket/lib ruby -I. test/functional/srv6_two_pes_test.rb
```

`programs_test.rb` and `sim_program_test.rb` run the programs as a
person does, SIGHUP included. A vtep4rd with no ports opens no raw
socket, and UDP port 4789 on 127.0.0.x needs no root, so they run
anywhere. `sim_test.rb` drives the sim over HTTP with the headers
routescope's one-line client sends, into a vtep4rd over real UDP.

A test that starts threads is run many times before it is trusted:
`two_vteps_test.rb` passed 20 of 20 when it was written, and the six
files together 10 of 10 when the last was added. A test that waits for
something a thread sends waits with a deadline, so a regression fails
it rather than hanging it.

The lab tier runs the real programs against the kernel's own VXLAN in
three network namespaces, so it needs root and `ip netns`. Without
them it omits itself, as bgp4r's `fwd_lab_netns_test.rb`; with
`VTEP4R_LAB_REQUIRED=1`, which CI's `lab` job sets, it fails instead,
so CI cannot pass with nothing tested:

```sh
sudo DATALINK_LIB=~/datalink-socket/lib ruby -I. test/lab/kernel_test.rb
sudo DATALINK_LIB=~/datalink-socket/lib ruby -I. test/lab/vlan_test.rb
sudo DATALINK_LIB=~/datalink-socket/lib ruby -I. test/lab/fault_matrix_test.rb
sudo DATALINK_LIB=~/datalink-socket/lib ruby -I. test/lab/mpls_test.rb
sudo DATALINK_LIB=~/datalink-socket/lib ruby -I. test/lab/srv6_test.rb
```

`srv6_test.rb` runs two vtep4rd as SRv6 PEs across plain IPv6 routing
in five namespaces, `vs6H1`, `vs6A`, `vs6P`, `vs6B` and `vs6H2`, and needs
tcpdump. Each PE's SIDs are put in its local table by the test, as
bgp4rd will put them (`docs/srv6.md`).

`mpls_test.rb` runs two vtep4rd as PEs across the kernel's label
switching in five namespaces, `vm4H1`, `vm4A`, `vm4P`, `vm4B` and
`vm4H2`, and needs the kernel's `mpls_router` and `mpls_iptunnel` and
tcpdump. It waits for tcpdump to say it listens, and for its file to
grow before stopping it: on a loaded VM a fixed wait missed frames.

**`docs/fault-matrix.md` is generated, never edited.** The matrix test
writes it when `VTEP4R_MATRIX_DOC` names the path:

```sh
sudo VTEP4R_MATRIX_DOC=docs/fault-matrix.md DATALINK_LIB=~/datalink-socket/lib ruby -I. test/lab/fault_matrix_test.rb
```

`test/unit/fault_matrix_doc_test.rb`, which needs no root, fails when the
catalog and the document disagree, so a new fault goes in with the
matrix run again. **Delivered is judged by a learned MAC**, one source
MAC per case per receiver, never by counters alone: the host's own
frames crossing the tunnel made counters read deliveries that were not
there.

It cleans up its namespaces, `vt4A`, `vt4B` and `vt4H`, and a run that
was killed leaves them for the next run to delete first. A new
namespace has `lo` down; the test brings it up, since vtep4r-sim's API
binds 127.0.0.1.

`vlan_test.rb` has namespaces of its own, `vl4A`, `vl4B` and `vl4H`:
vtep4rd's ports are VLAN devices on one trunk, one VNI each, against a
kernel VXLAN device per VNI (`docs/vlan.md`).

The image, as isis4r's, with datalink-socket as a named build context.
The `test` stage runs the unit tier, so an image that builds is one
whose library passes:

```sh
docker build -t vtep4r:latest --build-context datalink-socket=../datalink-socket .
docker build --target test --build-context datalink-socket=../datalink-socket .
```

Planned: `docs/running-tests.md` will be generated from the test list,
as bgp4r's is.

## Rules for agents

The same rules hold in every protocol repository, word for word. What
this repository adds follows them.

- Work on a branch named `claude/<short-topic>`. Never push to master,
  nor to a long `develop-` branch.
- Do not stack a pull request on another one's branch.
- One topic per pull request. Small diffs.
- Run the full unit suite before opening a pull request. All tests
  must pass.
- New behaviour needs a test. A fix needs a test that failed before it.
  **Check that the proof proved something:** break the code on
  purpose and see the test fail. Commit before you break it.
- Nothing is merged without the owner's explicit word.
- Larger work starts with a design in `docs/design/<topic>.md`, here
  or in routescope's, approved by the owner before any code.
- Update a branch by rebasing on the branch its pull request goes
  into, and pushing with `--force-with-lease`. Do not merge that
  branch into it.
- Cite the RFC section in a comment when you write wire format logic.
  Open the RFC and check the section against its text. Never cite from
  memory. The RFCs are in routescope's `specs/rfc/`, with their errata
  in `specs/errata/`.
- Measure rather than recall: counts, timings, what a router sends,
  what tcpdump prints. If a command can print it, do not write it from
  memory.
- Work out what the code was built to do before concluding it is
  wrong. Say "I do not know why this is like this" until you know.
- Do not delete or weaken a test to make a change pass.
- If you find a bug you are not fixing, list it in the pull request.
- Edit this file with the `Edit` tool, one passage at a time. A script
  that rewrote several passages at once corrupted bgp4r's (bgp4r
  #188); a scripted edit must check its result, not only its match.
- A plan that spans sessions goes in this file, under "Where the work
  is going", as phases with their status.
- Keep this file true in the pull request that makes it false.
- Nothing about routescope's cloud plans goes in this repository: not
  its documents, this file, branches, commits or pull requests. It is
  public.
- Write in plain, short sentences: code comments, documents, pull
  requests.

## Sharing ospflab with other sessions

Many sessions work on ospflab at once, each on its own topic. These
rules keep one from undoing another's work: rebuilding an image under a
lab, stopping a gate halfway, editing a lab's files. The reasons are in
routescope's `docs/design/shared-vm.md` (approved 2026-11-22).

1. **An image tagged `:latest` is master.** `~/routescope/tools/vm-update.sh`
   builds it from master, `vtep4r` included. To run a branch or
   a commit, build it under its own tag, `NAME:SHORTSHA`, with
   `~/routescope/tools/vm-build REPO REF --for PURPOSE`, and remove it with
   `--rm` when its runs are done (routescope `docs/vm-build.md`). Never
   build `NAME:latest` from a branch.
2. **The checkouts in `~` stay on main or master.** vm-update pulls them.
   Branch work happens in worktrees, never in `~/REPO`. Leave no change
   or untracked file there: every image built from that checkout is then
   marked edited, and a bundle's manifest says `+edited` (routescope #564).
3. **Do not edit `~/labs`.** To run a lab on another image or with other
   files, `routescope-labs fork LAB NAME` copies it to `~/labs/local/NAME`
   under a lab name of its own, so its containers do not collide with the
   original's. A compose lab's fork shares the one compose project, so it
   starts only when no other compose lab runs. Edit the copy, and
   `routescope-labs retire NAME` when done.
4. **Take the VM's lock around what disturbs others**,
   `~/routescope/tools/vm-lock` (routescope `docs/vm-lock.md`):
   - `exclusive` to restart Docker or routescope, or to stop or redeploy
     a lab you did not start. vm-update takes it itself.
   - `shared` for a gate or a scenario run.

   Run it as the VM's user, with `sudo` inside the command. It waits up
   to 15 minutes; when it gives up (exit 75), ask the user before trying
   again.
5. **A gate's containers have the names of routescope's copy of its
   lab**, `clab-LAB-NODE`. Until the gates run under a name of their own,
   stop routescope's copy through routescope before a gate, and start it
   again after, both under the lock.
6. **A lab run outside routescope** (one only on a branch, deployed by
   hand) is named in `~/vm-changes.md`, with the folder it came from.
7. **Each entry in `~/vm-changes.md` names the session** that made it.

## Where the work is going

The phases are in `docs/design/vtep4r.md`, "Work".

| Step | Status |
| --- | --- |
| 1. datalink-socket: sent frames | Done, datalink-socket #7 |
| 2. Skeleton, `Header`, `Packet` | Done, #2 |
| 3. `Validation` and `Fault` | Done, #3 |
| 4a. The VTEP's pure core | Done, #4 |
| 4b. The edges and the daemon loop | Done, #5 |
| 4c. The control API, `vtep4rd`, `vtep4r-cli` | Done, #6 |
| 4d. Events, `vni.add`/`del`, `config.reload` | Done, #7 |
| 5a. `VXLAN::Gen` | Done, #8 |
| 5b. `vtep4r-sim` | Done, #9 |
| 6a. The image and the lab tier | Done, #10 |
| 6b. The fault matrix | Done, #11 |
| 7. `vtep4r capture`, specified in routescope `docs/design/vtep-capture.md` (approved 2026-12-07) | Done, this pull request, on datalink-socket #13 (`docs/capture.md`) |

**EVPN with bgp4rd** is bgp4r's `docs/design/evpn.md` (approved
2026-11-25). Its pull request 0 is here: a MAC heard on a port moves
there from a VTEP the API set, the `mac` events say where a MAC was,
and a `flood` list in `evpn` mode is refused (this pull request). The
rest is in bgp4r: bgp4rd drives `vtep4rd` through its API.

**EVPN over MPLS** is bgp4r's `docs/design/evpn-mpls.md` (approved
2026-11-27). Its pull request 0, vtep4rd's MPLS edge, is here, in
three:

| Step | Status |
| --- | --- |
| 0a. The codec: `Mpls::Label`, `ControlWord`, `Packet`, `Validation`, `Fault` | Done, #16 |
| 0b. A bridge domain's encapsulation and labels, the Forwarder's MPLS paths, and the API | Done, #17 |
| 0c. The edge: receive, send, the transport's resolution; tests in network namespaces, and the check of FRR | Done, #18 |

FRR 10.7.1 imports EVPN routes from an MPLS PE into its VXLAN VNI,
with or without an Encapsulation community of type MPLS, and programs
VXLAN entries for them (`docs/mpls.md`). An FRR VXLAN leaf must not
share a route target with an MPLS MAC-VRF.

The owner's answers (2026-11-27): vtep4rd is the data plane, and VXLAN
leaves its name at a later stage; an explicit null on top is skipped on
receipt and never sent. The edge must take a packet only when its own
label is the bottom one: with no S bit, the stack reads into the frame
(`docs/mpls.md`).

**EVPN over SRv6** is bgp4r's `docs/design/evpn-srv6.md` (approved
2026-12-04). The kernel has no End.DT2U or End.DT2M and no L2 ingress
into SRv6, so vtep4rd is the data plane. Its pull request 0, vtep4rd's
SRv6 edge, is here (`docs/srv6.md`):

| Step | Status |
| --- | --- |
| 0. SRv6 bridge domains, their forwarding and API, the raw socket both ways with `IPV6_PMTUDISC_DO`, the routes to the remote SIDs; tests in network namespaces | Done, this pull request |

bgp4r's pull requests 1 and 2 come next: bgp4rd gives out the SIDs,
installs them as `local` routes, and drives vtep4rd with `vni.sids`,
`mac.add sid=` and `vni.flood.add sid=`.

**VLANs and QinQ** are `docs/design/vlan-vni.md` (approved 2026-11-28):
the kernel's VLAN devices are vtep4rd's ports, one VNI each, and
vtep4rd never reads a tag. What was set aside, background traffic and
reading the tags the kernel takes out, is in
`docs/design/vlan-notes.md`, notes and not a plan.

| Step | Status |
| --- | --- |
| 1. The parent rule, the `inner_vlan` drop, `inner_vlan_tag`, the lab tier with VLAN devices | Done, #19 |
| 2. routescope: `vxlan-vlan-ruby` and `vxlan-qinq-ruby` | Built, routescope #405 |
| 3. routescope: `vlan-down`, a device that is not a link (routescope `docs/design/device-down.md`) | Built, routescope #425 |
