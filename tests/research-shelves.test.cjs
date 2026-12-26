const {execFileSync}=require('node:child_process');process.stdout.write(execFileSync('php',[require('node:path').join(__dirname,'research-shelves.php')],{encoding:'utf8'}));
