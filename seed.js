require('dotenv').config();
const mongoose = require('mongoose');
const { faker } = require('@faker-js/faker');
const { Log, ErrorGroup, sha256Hex, extractTopStackFrame, ErrorOccurrence } = require('./server');
(async function seed(){
  try {
    console.log('Connecting to MongoDB for seed...');
    await mongoose.connect(process.env.MONGODB_URI, { useNewUrlParser: true, useUnifiedTopology: true });
    console.log('Seeding data (1000 logs + error occurrences) -- this may take a few seconds');
    const services = ['posts-service','auth-service','payments','search'];
    const errorMessages = [
      "TypeError: Cannot read property 'title' of undefined",
      'ReferenceError: user is not defined',
      'RangeError: Maximum call stack size exceeded'
    ];
    const bulkLogs = [];
    for (let i=0;i<900;i++){
      const s = services[Math.floor(Math.random()*services.length)];
      const ts = new Date(Date.now() - Math.floor(Math.random()*20*24*60*60*1000));
      bulkLogs.push({ ts, level: 'info', service: s, route: '/demo/'+Math.floor(Math.random()*100), method: 'GET', userId: 'u_'+Math.floor(Math.random()*100), sessionId: 's_'+Math.floor(Math.random()*1000), message: faker.lorem.sentence(), meta: { duration_ms: Math.floor(Math.random()*200) } });
    }
    await Log.insertMany(bulkLogs, { ordered: false });

    for (let i=0;i<100;i++){
      const idx = Math.floor(Math.random()*errorMessages.length);
      const msg = errorMessages[idx];
      const stack = `${msg}
    at Object.<anonymous> (/app/src/posts.js:45:23)
    at Module._compile (internal/modules/cjs/loader.js:778:30)`;
      const route = '/posts/'+Math.floor(Math.random()*20);
      const fingerprint = sha256Hex(msg + '|' + extractTopStackFrame(stack) + '|' + route);
      const ts = new Date(Date.now() - Math.floor(Math.random()*3*24*60*60*1000));
      const sample = { service: 'posts-service', route, method: 'POST', error_message: msg, stack, timestamp: ts.toISOString() };
      const ex = await ErrorGroup.findOne({ fingerprint });
      if (!ex) {
        await new ErrorGroup({ fingerprint, firstSeen: ts, lastSeen: ts, count: 1, status: 'open', severity: 'error', sampleEvent: sample }).save();
      } else {
        ex.lastSeen = ts; ex.count = (ex.count||0) + 1; await ex.save();
      }
      await new ErrorOccurrence({ fingerprint, ts, event: sample }).save();
    }
    console.log('Seeding complete');
    process.exit(0);
  } catch (err) { console.error('seed err', err); process.exit(1); }
})();