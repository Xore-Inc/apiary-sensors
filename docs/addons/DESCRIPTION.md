# The description of an add-on, version 2

An add-on is a sensor plus what has to be known about its data. This file format holds the second
part. The platform stores, shows, counts, enriches and protects the data of every add-on by reading
its description, and no other repository names the add-on in its code: a new one needs a change in
one place.

| File | What it is |
|---|---|
| [`schema/addon-v2.schema.json`](../../schema/addon-v2.schema.json) | the format, as JSON Schema 2020-12 |
| `addons/<name>/description.json` | the description of one add-on |
| [`schema/cases/`](../../schema/cases/) | examples every reader has to agree on, in any language |
| [`tools/addon_v2.py`](../../tools/addon_v2.py) | the reference: reader, rules, digest, group matching, translator |

No reader uses it yet. They follow one by one ([APIARY#5530](https://github.com/Xore-Inc/APIARY/issues/5530)),
and until the last one has, `platform.json` keeps its `sensors` section unchanged.

## What is in it

- **Who it is:** `name`, `title`, `summary`, `protocols`, and `kind`: a `sensor`, or a `block` (any
  other part of the platform that can be switched on).
- **`data.fields`:** every value worth knowing, each with its place in the record (`path`), a
  `label`, a `kind`, a `meaning`, who may see it (`seen_by`), and for a number its `unit` and
  whether it `adds_up`.
- **`data.events`:** groups of events with a name: which ones belong to it (`when`), who did it
  (`by`), what was done (`action`), how it ended (`outcome`), and which field plays which part
  (`roles`: account, secret, command, object, file, from, to).
- **`data.views`:** what matters most, in which order, and where. The platform draws it.
- **`settings`:** what an administrator can change, and the variable or secret of the add-on's own
  service each one sets.
- **`needs`:** other parts, disk space or hardware it cannot run without.

A sensor without `data` says why: `recorded_as` (a second machine of a sensor described elsewhere)
or `records_nothing` (another add-on records its visitors).

How the add-on is started (image, ports, networks, logs) is not in it. That stays in `addon.yaml`.

### Kinds

The kind says how a value is stored and what is calculated from it. A field of any kind may hold
several values.

| `kind` | The value | What the platform can do with it |
|---|---|---|
| `text` | words, names, codes | rank, filter, search |
| `number` | a JSON number, with a `unit` | order, smallest, largest, mean; a sum only if `adds_up` |
| `flag` | true or false | count, filter |
| `time` | RFC 3339 with its time zone | order, durations |
| `address` | one IPv4 or IPv6 address | origin, network, look-ups, map |
| `domain` | a name without protocol or path | look-ups |
| `link` | an address with its protocol | look-ups, never a link to click |
| `checksum` | hexadecimal; the length says which one | the file's page, look-ups |
| `file` | the name under which the add-on stored a file | the file's page |
| `fingerprint` | the result of one named `method` | compare within that method |
| `secret` | what somebody proves to be somebody with | count; the value for administrators only |
| `raw` | what was sent, as recorded (`encoding`) or as a structure | show; nothing is calculated |

### Meanings

The meaning ties a value to the same thing in other add-ons' data: every `account` is ranked,
linked and filtered together, whatever its field is called. Most are what they say; these are
easily confused:

- `account`: a name used to sign in. `claimed_name`: a name given without signing in.
- `operation`: what the protocol calls it (`GET`, `Browse`). `command`: what a person or a script
  typed. `object`: what either was aimed at.
- `bytes_in`: sent by the visitor. `bytes_out`: sent to the visitor.
- `target_*`: where the visitor wanted to go from here. `requested_name`: a name asked for in a
  question, such as a DNS query.
- `received_file`: brought by the visitor. `recording`: made by the add-on. A checksum with the
  meaning `file_checksum` is always that of a received file.
- `message`: words meant for a reader, such as a mail. For administrators only.
- `other`: nothing of the above. Only the label explains it.

### Views

`figures`: numbers of events of groups, or sums of fields that add up. `table`: columns in this
order. `top`: the most frequent values of one field. `lines`: numbers over time. `map`: addresses.
`timeline`: groups in the order they happened. `transcript`: fields of a session, one event after
the other. `files`: files with their checksums. `raw`: values as they were recorded.

### Settings

`sets` names a variable or a secret that the add-on's stack already has; a variable that several of
its services have is set for all of them. The platform keeps what an administrator entered, checks
it against the description, and restarts the add-on. A secret has no default and is never shown
again.

## Rules for every reader

1. **Refuse what you do not know.** Another `apiVersion`, an unknown key, an unknown kind or
   meaning: the whole description is refused with the reason, and the one before stays in use.
   Skipping an unknown key could skip a restriction. Every addition therefore gets a new version
   (`apiary.addon/v2.1`), and readers learn it before the first description uses it.
2. **Limits before content.** JSON in UTF-8, at most 64 KiB, at most 12 levels deep, no key twice
   in one object, whole numbers up to 2^53 - 1 only, no control characters in any text. Check these
   before the schema; the schema limits every list and every text.
3. **Then the rules a schema cannot express:** ids, paths and names of variables are unique; what a
   group, a role or a view names exists and has a fitting kind; the meanings `event_time`,
   `event_name`, `session`, `protocol`, `source_address`, `source_port`, `target_address` and
   `target_port` are each given to one field at most; defaults lie within their limits. `problems`
   in the reference has all of them, and `schema/cases/description-refused.json` has an example for
   each.
4. **The stricter rule wins.** `seen_by: viewer` means that the add-on has no objection. The
   platform's own rules about what a viewer sees still apply, and the same holds for look-ups at
   outside services: a field can forbid one (`outside_lookup: false`) and never ask for one.
5. **Who may see what follows from the fields:**
   - a field inside another one (`a` and `a.b`) is shown to viewers only when both allow it;
   - of several fields in `of`, the first one that is there *and that this person may see* counts;
   - a group that compares the value of an administrators' field is for administrators;
     `present` tells nothing about the value and is not restricted;
   - a value the description does not name is for administrators. In a translated description
     (below) it stays as it is today.
6. **Numbers are numbers.** They are stored and ordered as such: 2 comes before 10. A `number` may
   have decimals. A code made of digits (a status, a port, a record type) is a `text`.
7. **Conditions compare text:** whole and with their case. A flag is `true` or `false`, a whole
   number has no leading zeros and no decimals. Of a list, any one value is enough for `is`,
   `contains` and `present`; `is_not` needs all of them to differ, and holds when the value is
   missing. An empty text, an empty list and nothing at all are not present; zero and false are.
   `schema/cases/description-groups.json` has each of these.
8. **Nothing in it is markup or code.** Show texts as text, and never as a link.

## The digest

Two files say the same if their digests are equal: SHA-256 over the description as JSON with sorted
keys, no spaces and nothing escaped that need not be
([RFC 8785](https://www.rfc-editor.org/rfc/rfc8785); all keys are ASCII and all numbers whole). The
order of keys and the spelling do not matter, the order of a list does. An image, a port or any
other change of `addon.yaml` leaves it as it is. `schema/cases/description-accepted.json` has the
digest of every example and one canonical text. Go and some other languages escape `&`, `<`
and `>` unless told not to.

## Where `description.json` comes from

**Translated.** For an `addon.yaml` with a `dashboard` section, `tools/apiary addon render` writes
the description next to it, and CI fails when it is out of date. The translator knows names of
fields, never names of add-ons. Version 1 says nothing about kind, meaning or who may see a value,
so these are concluded from the name, and the description is marked `translated_from`: a reader
must not drop any rule of its own because of it. A name that can mean two things gets the meaning
that allows less. A name the translator does not know becomes text for administrators only, and
`validate` names it. It states no `roles`, because version 1 does not know who did what.

**Written by a person.** Delete the `dashboard` section from `addon.yaml`, put `ingress` in its
place, and write `description.json` without `translated_from`. Then `render` leaves the file alone,
checks it, and derives the older catalog entry in `platform.json` from it. An add-on is described
once, in one of the two ways; both together are refused.

Two things of version 1 are not carried over: `mono` and `badge` in a column. Typeface and colour
follow from a field's kind and meaning, so that the same thing looks the same for every add-on.
Everything else comes back out of the translation, which a test proves for every add-on.

## The sections of `platform.json`

[`schema/platform-sections.schema.json`](../../schema/platform-sections.schema.json) describes
`filebeat`, `sources` and `sensors`, with examples in `schema/cases/sections/`. There the rule is the
other way round: additional keys are allowed, because that file is made by this repository's own
tool and holds no rules about who may see what. An incompatible change raises its `schema` number,
and a reader that does not know the number keeps the file it has.

## Decided against

| Idea | Why not |
|---|---|
| Ignore unknown keys, for easier additions | An older reader would silently skip a restriction. A new version costs one release of the readers and fails loudly. |
| Extend version 1 in place | Its readers would take a description they only half understand. Version 1 also mixes what the platform has to know with how the add-on is started. |
| Keep one file for both parts | The image changes weekly and the meaning of a field hardly ever. Apart, the digest changes only when the meaning does, and a reader of the data never gets to see how something is started. |
| YAML | The same YAML text means different things to different parsers (`no`, `1_000`, dates, anchors, keys given twice). Five readers in several languages have to agree, so it is JSON. |
| Free text for units and meanings | Two authors write "ms" and "millisecond", and nothing can be calculated from either. A fixed list, with `other` for what is not on it: then the label explains it and the platform concludes nothing. |
| Queries, patterns, formulas or scripts | They would make a description a program that runs in the platform. A group is at most four plain comparisons. What is calculated follows from a field's kind. |
| Regular expressions in conditions | They differ between languages, and a slow one could block a reader. `contains` with at least three characters covers what the sensors use. |
| Severity, attack techniques or confidence | The platform judges by the same rules for everybody; an add-on that rates its own events would make them impossible to compare. It states facts: action, outcome, parts played. |
| Colours, typefaces, icons, HTML | The platform decides how things look. An add-on says what matters and in which order. |
| `seen_by` with a default | Forgetting it must not decide who sees a value. It has to be written, for each field. |
| Letting an add-on widen the platform's rules | One wrong word would then publish a password. It can only narrow them. |
| A rule for who may see a group or a view | It would repeat what the fields say and could contradict them. |
| Own storage mappings or pipelines | They belong to one version of one database. The platform derives them from kinds. |
| A number for every later idea: tables of readings, ordered lists, files with parts | No reader needs them yet. Each can come as an addition with a new version. |
| A revision number kept by hand | It would be forgotten. The digest says whether something changed; `version` is for people. |
| The algorithm of a checksum | Its length says it. |
| A list of what a block offers | `needs` names the add-ons themselves, and alternatives side by side. Names for abilities would be a second list of names to agree on, for a handful of blocks. |
| Memory, processor time and ports under `needs` | They are in the stack already, and two places would disagree. |
| Kinds for codes, ports and identifiers | They are texts that happen to have digits; nothing is calculated from them. Their `meaning` tells them apart. |
| One file with all descriptions, or a copy inside `platform.json` | An add-on is one folder. A change to one add-on changes one file, and today's readers of `platform.json` keep exactly the file they have. |
