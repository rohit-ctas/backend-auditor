Before writing code in packages/core, check: does this import fs write APIs or child_process?
If yes, it must live in the approved module or be rejected. Run `npm run test:safety` after any change in packages/core/src/safety, discovery, scanners or analysis.
