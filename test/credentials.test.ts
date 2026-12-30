import { describe, expect, it } from 'vitest';
import { scrubLocalText } from '../src/index.js';

describe('passwords and database connections', () => {
  it.each([
    ['DB_PASSWORD=demo!42', 'DB_PASSWORD=[PASSWORD_1]'],
    ['PGPASSWORD=p@ss#123', 'PGPASSWORD=[PASSWORD_1]'],
    ['{"dbPassword":"demo42"}', '{"dbPassword":"[PASSWORD_1]"}'],
    ['passwd: ab&cd+E==', 'passwd: [PASSWORD_1]'],
    ['password=p[]-#$', 'password=[PASSWORD_1]'],
    ['密码：试用口令，角色：读者', '密码：[PASSWORD_1]，角色：读者'],
    ['“密码”：“测试 口令”', '“密码”：“[PASSWORD_1]”'],
    ['密码=‘测试;口令’', '密码=‘[PASSWORD_1]’'],
    ['{"password":"demo phrase","role":"reader"}', '{"password":"[PASSWORD_1]","role":"reader"}'],
    [String.raw`{"password":"a\"b\\c; ,d"}`, '{"password":"[PASSWORD_1]"}'],
    [String.raw`'passphrase' = 'a\'b c'`, "'passphrase' = '[PASSWORD_1]'"],
    ['Server=db.test;Password=demo42;Database=shop', 'Server=db.test;Password=[PASSWORD_1];Database=shop'],
    ['UID=demo;Pwd={a;b}}c};Encrypt=yes', 'UID=demo;Pwd={[PASSWORD_1]};Encrypt=yes'],
    ['UID=demo; PWD=/test42;Encrypt=yes', 'UID=demo; PWD=[PASSWORD_1];Encrypt=yes'],
    ['uid=demo;pwd="a""b;c";', 'uid=demo;pwd="[PASSWORD_1]";'],
    ['?user=demo&pwd=fake%21&lang=en', '?user=demo&pwd=[PASSWORD_1]&lang=en'],
    ['?pwd=/abc&lang=en', '?pwd=[PASSWORD_1]&lang=en'],
  ])('preserves field boundaries in %s', (text, redactedText) => {
    expect(scrubLocalText({ text })).toStrictEqual({
      redactedText, findingsCount: 1, categories: ['PASSWORD'], retryable: false,
    });
  });

  it.each([
    'postgresql://demo:fake@db.test/shop?sslmode=require',
    'postgres://demo:p%40ss@localhost:5432/app',
    'postgresql+psycopg2://demo:fake@localhost/shop',
    'postgresql://demo@db.test/shop?password=fake',
    'mysql://demo:a,b;c@localhost/app',
    'mysql://demo:fake@127.0.0.1:3306/app',
    'mariadb://demo:fake@db/app',
    'mongodb://demo:fake@db1:27017,db2:27018/app?replicaSet=rs0',
    'mongodb+srv://demo:fake@cluster.example.test/app?retryWrites=true&w=majority',
    'redis://:fake@[::1]:6379/0',
    'REDISS://demo:fake@cache.test:6380',
    'mssql://demo:fake@db.test:1433/shop',
    'jdbc:sqlserver://db.test:1433;databaseName=shop;user=demo;password=fake;encrypt=true',
    'jdbc:sqlserver://db.test;user=demo;password={a;b}}c};encrypt=true',
    'jdbc:mysql://db.test/app?user=demo&password=fake&useSSL=true',
    'postgresql://db.test/shop?password=fake',
  ])('redacts the full connection once in %s', (url) => {
    expect(scrubLocalText({ text: `{"url":"${url}","ok":true}` })).toStrictEqual({
      redactedText: '{"url":"[DATABASE_URL_1]","ok":true}',
      findingsCount: 1, categories: ['DATABASE_URL'], retryable: false,
    });
  });

  it.each([
    'Change your password. Password reset succeeded. pass=ok',
    'notpassword=demo password_hint=pet passwordHash=abc passwordless=true',
    'password == expected || password === null',
    'interface User { password: string; }',
    'password=\r\nnext=ok pwd="" passwd=\'\'',
    '{"password":null,"pwd":false,"passphrase":true}',
    'password=${DB_PASSWORD} passwd=process.env.PASS pwd=******',
    'password=[PASSWORD_1] passwd="[PASSWORD_abc123def456]" pwd=[REDACTED]',
    'UID=demo;Pwd={[PASSWORD_1]};Encrypt=yes',
    'PWD=/home/demo PWD="C:\\work\\demo"',
    'https://example.test/reset-password?user=demo file:///tmp/mysql.db',
    'postgresql://localhost:5432/shop redis://cache:6379/0 mongodb://db1,db2/app',
    'mysql://demo:@localhost/db mysql://localhost/db?password=&useSSL=true',
    'postgres://user:${DB_PASSWORD}@localhost/app mysql://localhost/db?password=${DB_PASSWORD}',
    'notmysql://demo:fake@localhost/db postgres://demo:fake@',
  ])('does not introduce a finding for %s', (text) => {
    expect(scrubLocalText({ text })).toStrictEqual({
      redactedText: text, findingsCount: 0, categories: [], retryable: false,
    });
  });

  it('does not consume unrelated fields or other credentials after a database URI', () => {
    const text = 'mysql://u:p@db,ok=true postgres://u:p@host/shop;token=demo';
    expect(scrubLocalText({ text })).toStrictEqual({
      redactedText: '[DATABASE_URL_1],ok=true [DATABASE_URL_2];token=[TOKEN_1]',
      findingsCount: 3, categories: ['DATABASE_URL', 'TOKEN'], retryable: false,
    });
  });

  it('keeps adjacent text and assigns overlaps to the complete credential', () => {
    const text = 'pwd=13800138000 13800138000 password="a@example.com" (postgres://u:sk-demo123@db.test/app).';
    expect(scrubLocalText({ text, customPatterns: ['sk-demo123', 'a@example.com'] })).toStrictEqual({
      redactedText: 'pwd=[PASSWORD_1] [PHONE_1] password="[PASSWORD_2]" ([DATABASE_URL_1]).',
      findingsCount: 4, categories: ['PASSWORD', 'PHONE', 'DATABASE_URL'], retryable: false,
    });
  });

  it('reuses exact values across field names and counts every occurrence', () => {
    const url = 'redis://:demo@localhost:6379/0';
    const text = `passwd=demo ${url}，password="demo" pwd=Demo ${url}。`;
    expect(scrubLocalText({ text })).toStrictEqual({
      redactedText: 'passwd=[PASSWORD_1] [DATABASE_URL_1]，password="[PASSWORD_2]" pwd=[PASSWORD_3] [DATABASE_URL_2]。',
      findingsCount: 5, categories: ['PASSWORD', 'DATABASE_URL'], retryable: false,
    });
    expect(scrubLocalText({ text, stablePlaceholders: true })).toStrictEqual({
      redactedText: 'passwd=[PASSWORD_1] [DATABASE_URL_1]，password="[PASSWORD_1]" pwd=[PASSWORD_2] [DATABASE_URL_1]。',
      findingsCount: 5, categories: ['PASSWORD', 'DATABASE_URL'], retryable: false,
    });
  });

  it.each([
    ['hash', 'pwd=[PASSWORD_e6120be71fb2] [DATABASE_URL_059918bbf637]'],
    ['mask', 'pwd=de**42 re*********************/0'],
  ] as const)('uses the same value boundaries in %s mode', (mode, redactedText) => {
    expect(scrubLocalText({ text: 'pwd=demo42 redis://:fake@localhost/0', mode })).toStrictEqual({
      redactedText, findingsCount: 2, categories: ['PASSWORD', 'DATABASE_URL'], retryable: false,
    });
  });
});
