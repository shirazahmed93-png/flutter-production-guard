# Scoring

The score answers one question: how much of what the tool could check is in order? The numbers are in [`score.dart`](../lib/src/core/score.dart).

## Each category starts at 100

| Severity | Points | | Confidence | Factor |
| --- | ---: | --- | --- | ---: |
| Critical | 60 | | High | 1.0 |
| High | 25 | | Medium | 0.7 |
| Medium | 10 | | Low | 0.3 |
| Low | 3 | | | |
| Info | 0 | | | |

Points × factor is subtracted for every finding. One rule can subtract at most twice its worst finding, so fifty `print()` calls do not count fifty times.

## The overall score is a weighted average

Security 30, release readiness 20, platform readiness 15, dependencies 15, configuration 8, testing 7, code quality 5.

A category in which nothing could run is "not assessed" and left out. It does not count as 100.

## Serious findings cap it

An open critical finding limits the score to 39, a high one to 69. Low-confidence findings never cap it.

## What the score does not say

Skipped checks, manual checks and suppressed findings do not change it. Two projects with the same score can have had different checks run, so read the counts next to it. **A score of 100 means that these checks found nothing. It does not mean that the app is secure or that a store will accept it.**
