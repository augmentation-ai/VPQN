#!/usr/bin/env node
'use strict';
const {spawnSync} = require('node:child_process');
const path = require('node:path');
const win = process.platform === 'win32';
const args = win ? ['-3'] : [];
args.push('-I', '-B', '-c', 'import runpy,sys; p=sys.argv.pop(1); sys.exit(runpy.run_path(p)["augshell"]())', path.join(__dirname, '..', 'launcher.py'), ...process.argv.slice(2));
const result = spawnSync(win ? 'py' : 'python3', args, {stdio: 'inherit', shell: false});
process.exitCode = result.status ?? 1;
