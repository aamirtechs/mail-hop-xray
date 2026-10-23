# Mail Hop Xray
Live page: https://aamirtechs.github.io/mail-hop-xray/

Paste raw headers or drop an .eml and get the delivery path, per-hop delay and SPF, DKIM and DMARC verdict. It runs entirely in the browser so catalogues, files and text you paste stay on your device. Built for busy operators who need a correct answer and a downloadable file, not another account.

## Features
- Paste raw headers or drop an .eml file, parsed locally
- Hop timeline with delays over 30 seconds flagged and total transit time
- Authentication-Results parsing for SPF, DKIM and DMARC plus alignment
- Spam headers decoded including X-Spam-Status and SCL
- One-click redacted report with IPs and emails masked, as a download

## How it works
Paste or upload your input, choose the options, and run the tool. Processing happens locally in src/logic.js and the page wiring. You can review the results on screen and download the output file.

## Privacy
Runs 100% in your browser. Your files never leave this device, nothing is uploaded,
and there is no tracking.

## Development
Core logic lives in `src/logic.js` and is shared by the page and the tests.
Run the tests with `npm test`.

## License
MIT, Copyright 2026 Amir Hussain.
