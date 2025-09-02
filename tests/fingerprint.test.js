const { createHash } = require('crypto');
function fp(msg, frame, route){ return createHash('sha256').update(msg + '|' + frame + '|' + route).digest('hex'); }

test('fingerprint stable and deterministic', ()=>{
  const a = fp('err','at Object.foo (x.js:1)','/x');
  const b = fp('err','at Object.foo (x.js:1)','/x');
  expect(a).toBe(b);
});