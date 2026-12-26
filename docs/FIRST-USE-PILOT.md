# First use: can you read a network report without a guide?

From a trusted WireScope **source checkout** with Python 3.9+, run one command.
No install, account, capture, network permission or browser automation is needed:

```sh
python3 scripts/first_use_pilot.py ./my-new-pilot
```

По-русски: `python3 scripts/first_use_pilot.py ./my-new-pilot --lang ru`. Открой
созданный `report.html` локально. На каждый вопрос можно ответить числом, нажать
`?` для подсказки или `-` для пропуска. Никому ничего не отправляется.

Open the displayed HTML path in your browser yourself. Use only that report;
all requests are invented. The terminal asks three short questions about the
overview, a slow resource, and what an error actually proves. Request a hint
with `?`, skip with `-`, or quit with Ctrl-C. No need to install or enable
any sensors. The directory must be new; choose another to retake the exercise.
A retake is not another participant.

After the questions the terminal previews **exactly** the JSON it can save.
Only type `y` if you want to keep it. The optional `feedback.json` contains
only a schema identifier, demo version, exercise basis and task outcomes;
no raw answers, report paths, names, email, hostnames, timestamps or machine
identifiers. The invented report remains local even if you decline or quit.
No file is uploaded. You decide whether to share the feedback separately.
Terminal history/recording and your browser's local history are outside the kit.

## For the maintainer, before any invitation

- First see whether a new tester can open the report unaided. If they cannot,
  that is a blocker the JSON **cannot record**: do not count them as a success.
- Explain that sharing is optional; do not request a real capture, tab list,
  terminal transcript or screen recording. Do not send invitations without
  approval. Invite people who have not previously seen the exercise.
- For each task, report **counts** of unaided correct, correct after a hint,
  incorrect, and skipped. If there are five attempts but only three voluntary
  responses, report them separately; do not silently drop nonrespondents.
- Ask (only if the person wants to discuss it): “What did you expect to click
  next?” Use this to choose one concrete label, layout or documentation fix.
  Validate the change with fresh volunteers; preserve the question set and
  demo version when comparing results.
- These files are editable, unverified local exercises. They neither identify
  distinct testers nor measure real adoption, accuracy or network performance.
  Automated QA or the author's rehearsals are not human pilot evidence.

For an answer key after the exercise, see the [demo snapshot](DEMO-SNAPSHOT.md)
and [guided quickstart](QUICKSTART.md). This is separate from build/release QA.
