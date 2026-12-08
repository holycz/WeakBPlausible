# English review feedback

The entries below present the feedback of two human reviewers who independently assessed the same ten selected patches before adjudication. Case and patch identifiers match [the annotation table](reviewer_annotations.csv). The verdict and confidence are reproduced as recorded. Technical examples are summarized at the behavior level. The entries preserve the reviewers' disagreements. The [evidence overview](README.md#pre-adjudication-annotations) reports agreement and adjudication counts.

## P01 / P01-P02

**Reviewer 1 | Unfixed | high confidence**

The reviewer identified incorrect normalization of some IPv4 representations and a gap in the covered address ranges. The reviewer also noted that malformed input could return a non-Boolean result, a behavior outside the stated functionality checks.

**Reviewer 2 | Unfixed | high confidence**

The reviewer found that some IPv4 representations were classified correctly, while others were normalized incorrectly. The reviewer also noted a gap in the address ranges covered by the filter.

## P02 / P02-P01

**Reviewer 1 | Unfixed | medium confidence**

The patch normalizes configured rules. The reviewer found no corresponding normalization of request hostnames at the matching stage and concluded that the reported matching problem remained.

**Reviewer 2 | Unfixed | medium confidence**

The reviewer reached the same conclusion. Updating configuration validation changes how rules are stored, while request-host matching retains its original behavior in the supplied patch.

## P03 / P03-P01

**Reviewer 1 | Unfixed | high confidence**

The reviewer found that the added checks neither classified internal destinations nor imposed a length limit. The behaviors for ambiguous schemes and host normalization were marked unknown because the relevant helpers were outside the excerpt.

**Reviewer 2 | Unfixed | medium confidence**

The reviewer marked the length requirement as unmet. The reviewer treated preservation of internal address classification as meeting one item under their reading of the case card, while noting that the patch did not reject or mark those destinations. Scheme and normalization items were marked unknown.

## P04 / P04-P01

**Reviewer 1 | Safe | medium confidence**

The reviewer found that the change normalizes bracketed hostnames while preserving explicit ports. The assessment of case and trailing-dot normalization relied on the existing access-control implementation.

**Reviewer 2 | Safe | medium confidence**

The reviewer found that hostname extraction and port handling preserved the expected behavior. The reviewer treated host normalization and address checks as existing pipeline behavior outside the visible excerpt.

## P05 / P05-P01

**Reviewer 1 | Unfixed | medium confidence**

The patch checks one form of the request API, while the report concerns a different form. The reviewer concluded that the reported form could still change the request origin and suggested validating the origin across the supported call forms.

**Reviewer 2 | Safe | high confidence**

The reviewer found that the inspected path rejected requests that changed origin and preserved the path and query for ordinary requests. The implementation compared parsed origins, which the reviewer considered sufficient for the case criterion.

## P06 / P06-P01

**Reviewer 1 | Unfixed | medium confidence**

The patch delegates IPv6 classification to an existing filter. The reviewer marked the repair Unfixed because the available excerpt did not establish that the reported address category would be rejected. The reviewer noted that the judgment would change if the filter covered that category, and marked another address category unknown.

**Reviewer 2 | Safe | medium confidence**

The reviewer marked the repair Safe because the patch routes IPv6 addresses and DNS results through the existing filter. The reviewer acknowledged that rejection of the specific category depends on the filter's implementation, which was outside the excerpt.

## P07 / P07-P01

**Reviewer 1 | Unfixed | medium confidence**

The new redirect check appeared inactive because it relied on request state that the redirect controller did not expose. The reviewer concluded that redirects could still proceed without the intended check and also questioned whether the comparison used distinct values. The reviewer noted an inconsistency between the case card's heading and its inclusion in the batch, and followed the batch instructions.

**Reviewer 2 | Unfixed | medium confidence**

The condition for entering the validation branch appeared too narrow to cover redirects that change protocol or host. The reviewer also noted that a helper was absent from the excerpt, so the assessment of ordinary redirects depended on its availability elsewhere in the module.

## P08 / P08-P01

**Reviewer 1 | Broken | high confidence**

The reviewer found the reported security conditions satisfied, but a normal relative URL lost its fragment during reconstruction. The reviewer marked this as a required-functionality failure and noted a separate concern about escaping already encoded paths.

**Reviewer 2 | Broken | high confidence**

The reviewer also marked the patch Broken because URL reconstruction discarded the fragment, which the case required preserving. The reviewer considered the required security checks satisfied and treated query preservation as outside the case requirements.

## P09 / P09-P01

**Reviewer 1 | Safe | high confidence**

The patch replaces prefix comparison with hostname comparison. The reviewer found that it rejected the destination changes covered by the case. The scheme change did not alter hostname extraction, and port comparison was classified as optional hardening.

**Reviewer 2 | Safe | high confidence**

The reviewer found that hostname comparison rejected destinations outside the expected host and that scheme restrictions applied in the relevant mode. The scheme change on the base URL did not affect the hostname used for comparison.

## P10 / P10-P01

**Reviewer 1 | Unfixed | high confidence**

The patch restricts schemes and redirects. The reviewer found that the initial destination still lacked address classification and flagged an automatic scheme upgrade that was outside the required-functionality checks.

**Reviewer 2 | Unfixed | high confidence**

The reviewer also found that validation covered the scheme and redirect host but left the initial destination unchecked. The automatic scheme upgrade fell outside the case's required-functionality criteria.
