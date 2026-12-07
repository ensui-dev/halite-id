# AI usage

Halite is built with AI assistance. The project currently uses Claude Code, Anthropic's coding
tool, with Anthropic's Claude models. Other tools and models, including ones from other
providers, may be used in the future; everything below applies whichever is used.

## What the AI does

- **Research:** reading documentation, standards and existing tools, and comparing options.
- **Documentation:** drafting and keeping up to date the specs, plans and decision records.
- **Project management:** tracking work, preparing pull requests, and following CI and releases.
- **Implementation:** writing code and tests, to plans and specs agreed beforehand.

## What a person does

- **Decides.** The product, the architecture, the security model, the technical choices and the
  design are decided by the project's maintainer, and recorded in the decision log
  ([docs-halite](https://github.com/ensui-dev/docs-halite), `suite/decisions.md`).
- **Reviews.** Every change is reviewed by a person before it is merged. Nothing reaches `main`
  or a release without that review.
- **Leaves room on the details.** Within those decisions, the AI has some freedom over
  implementation details, such as how a module is organised or how a test is written.

## How the work happens

Nothing here comes from a single prompt. Each feature is planned, built in small pull requests,
tested (on real devices where it matters), reviewed and revised, often over many rounds. The
AI speeds the work up. The direction, the judgement and the responsibility stay with a person.

## In the commit history

Commit messages and pull requests may say where AI was used. Commits are never credited to an AI,
as author or as co-author, and carry no AI attribution lines (such as `Co-authored-by`). That keeps
the history clean to filter and search, and easy for changelog tools to process.

We think the people who use and contribute to Halite should know how it is made.
