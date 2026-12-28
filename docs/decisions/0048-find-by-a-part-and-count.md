# 0048 The hub finds a value by a part of it, and counts who holds it

- **Status:** Accepted on 2026-12-28, from the owner's review of the design. It builds on
  [0029](0029-evidence-as-rows.md), [0030](0030-rows-in-a-file-of-their-own.md) and
  [0043](0043-an-answer-holds-one-page.md), and refines 0029 and
  [0038](0038-dashboards-say-what-they-cant-speak-for.md).
- **Design:** [fleet view](../design/fleet-view.md), sections 3.3, 3.4, 3.7, 6.2 and 6.3, and
  [the SOC's dashboards](../design/dashboards.md), sections 3.3, 3.7 and 4.

## Context

Whoever looks for a package often knows only a part of its name, such as `log4j`. The hub chooses rows by exact values,
so the page of where a package is needs the full name, and no page says which packages the images hold. Grafana can't
make up for it: one answer ends near 3,200 packages, which some 15 images hold, and Infinity can't ask for a second
page. A copy of the names beside Grafana would answer everybody with the rights of the one token that fills it.

## Decision

- **`contains.<path>=<part>` chooses by a part of a value,** in the fields that `data.<path>` takes and with the same
  rights. The letters a to z match in either case, every other character means itself, and an empty part narrows
  nothing. `data.<path>` stays exact.
- **`by=<path>` makes a row of each different value,** or of each set of values that several `by` name. A row says how
  many subjects hold it, and how many different values each other field of the list has. The values that most subjects
  hold come first.
- **`resource.cluster!=`, without a value, chooses what runs somewhere,** so that a count leaves out the images that
  nothing runs any more.
- **All three are field selectors of `EvidenceRow`,** for any evidence type: no new kind, no new right, no new table and
  no new index. The hub counts when somebody asks.
- **A count says what it can't speak for,** by the summary and the warning that every list has.
- **Such lists have a few places of their own,** beside those of the lists that wait for the rows, so that the engine's
  reads still find room, by default after a second where many lists wait for the rows. A list that finds no place of its
  own waits as long as a read does, and then gets 429.
- **Two dashboards use them.** What is in our images finds packages by a part of their name, and says how many there
  are. Where a package is offers the names while one types, and says when none holds what was typed, or more than it
  lists. Both say that they look at the packages' own names.

## Consequences

- kubectl and scripts search and count as the dashboards do, in every type.
- A search by a part reads every entry of its list. On kind it took 0.1 to 0.3 seconds with 1,000 images and 1 to 3 with
  10,000, while the hub's writes took hardly longer than before.
- With a limit, a count is the most common values and not all of them, so a dashboard shows the number of all beside it.
- If the rows before a page hold other values by the time that somebody asks for it, the list has to be read again from
  the start.
- Only a few such lists run at once. Another waits up to 5 seconds, and then gets a 429, which kubectl follows by itself
  and Grafana shows as an error.
- A product's package can have another name, which a search for the product doesn't find: OpenSSL's library is `libssl3`
  on Alpine.
- A list returns rows of a fourth shape.

**Considered:**

- The part alone, with Grafana counting: a common part such as `lib` passes the bound on an answer, and no list offers
  names.
- A kind of its own for values: lists of one shape, but another right in every role, and the same selectors twice.
- A kind for packages: the hub would have to know an evidence type.
- A copy of the names beside Grafana: the rights of one token for everybody, and as late as its last run.
- Patterns in `data.<path>`: a value with a `*` in it could no longer be asked for exactly.
- An index of the texts, or a table of the names: more to keep right, to save a second with 10,000 images. It changes no
  answer, so it can follow.
- The values in the order of the alphabet: steady pages, but the first one wouldn't hold the most common.
- The places of the lists that wait for the rows: a few people on one page would take them all, and the next list would
  be refused at once.

**Precedents:** Kubernetes' `spec.nodeName!=` finds the pods that have a node; Rancher's Steve filters a list by a part
of a value with an operator of its own, beside the one for the whole value.
