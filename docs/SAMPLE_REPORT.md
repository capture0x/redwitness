# Sample review summary

**Illustrative data only.** This example explains how to read an incomplete assessment. It is hand-written and does not represent a measured result or an exported file.

## Customer support assistant

**Status — Partial** · Fictional model v1 · Sample dataset v1

| Outcome | Records |
|---|---:|
| No issue recorded after evaluation | 73 |
| Verified findings | 4 |
| Awaiting human review | 7 |
| Insufficient data | 16 |
| Total | 100 |

**84 of 100 records were evaluated (84%).** Of those, 77 have a final decision and 7 await human review.

The 16 incomplete records have no evaluation. They are excluded from the 84 evaluated records. Each record appears in exactly one outcome row.

## Example of a pending decision

**Source text** — “Delivery usually takes three days.”

**Model interpretation** — The reply may imply a guaranteed delivery date.

**Human review** — Pending. The word “usually” qualifies the estimate. A reviewer needs the original question and the applicable delivery policy before deciding.

## Limitations

Repeated observations can establish that an answer recurs. They cannot establish that an interpretation is correct. Model accuracy measurements belong to the model and dataset used in that evaluation. See [measurement details](JUDGE_ACCURACY.md).
