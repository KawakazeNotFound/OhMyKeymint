import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import vm from 'node:vm'
import ts from 'typescript'

const source = readFileSync(new URL('../src/vue/SoterIdentityDialog.vue', import.meta.url), 'utf8')
  .split('<script setup lang="ts">')[1].split('</script>')[0]
const ast = ts.createSourceFile('SoterIdentityDialog.vue', source, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS)

function compile(text, globals, expression = false) {
  const code = ts.transpileModule(expression ? `(${text})` : text, {
    compilerOptions: { target: ts.ScriptTarget.ES2022 },
  }).outputText
  return vm.runInNewContext(code, globals)
}

function computedValue(name, globals) {
  const declaration = ast.statements.filter(ts.isVariableStatement)
    .flatMap(statement => [...statement.declarationList.declarations])
    .find(node => node.name.getText(ast) === name)
  return compile(declaration.initializer.getText(ast), {
    computed: callback => ({ get value() { return callback() } }), ...globals,
  }, true)
}

test('local SOTER parser accepts optional signing modes and existing configurations', () => {
  const cliSource = readFileSync(new URL('../src/cli.ts', import.meta.url), 'utf8')
  const cliAst = ts.createSourceFile('cli.ts', cliSource, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS)
  const method = cliAst.statements.find(node => ts.isClassDeclaration(node) && node.name?.text === 'Cli')
    .members.find(node => node.name?.getText(cliAst) === '#parseSoterLocal')
  const helpers = cliAst.statements.filter(node => ts.isFunctionDeclaration(node)
    && ['parseCanonicalJson', 'isRecord'].includes(node.name?.text))
    .map(node => node.getText(cliAst)).join('\n')
  const parser = compile(`${helpers}\nclass Parser {
    ${method.getText(cliAst)}
    parse(output: string) { return this.#parseSoterLocal(output) }
  }\nnew Parser()`, {})
  const base = { version: 1, enabled: false, identities: [], apps: {} }
  for (const state of [base, { ...base, forge_bio: false }, { ...base, forge_bio: true },
    { ...base, ask_certs: false }, { ...base, ask_certs: true },
    { ...base, forge_bio: true, ask_certs: true }]) {
    assert.equal(JSON.stringify(parser.parse(JSON.stringify(state))), JSON.stringify(state))
  }
  assert.throws(() => parser.parse(JSON.stringify({ ...base, forge_bio: 'true' })),
    /Invalid local SOTER identity response/)
  for (const ask_certs of ['true', 1, null, {}, []]) {
    assert.throws(() => parser.parse(JSON.stringify({ ...base, ask_certs })),
      /Invalid local SOTER identity response/)
  }
})

test('ask_certs management encodes the opt-in action without changing other policy', async () => {
  const cliSource = readFileSync(new URL('../src/cli.ts', import.meta.url), 'utf8')
  const cliAst = ts.createSourceFile('cli.ts', cliSource, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS)
  const method = cliAst.statements.find(node => ts.isClassDeclaration(node) && node.name?.text === 'Cli')
    .members.find(node => node.name?.getText(cliAst) === 'changeSoterLocal')
  const encoders = cliAst.statements.filter(node => ts.isFunctionDeclaration(node)
    && ['encodeBase64Bytes', 'encodeBase64Utf8'].includes(node.name?.text))
    .map(node => node.getText(cliAst)).join('\n')
  const calls = []
  const client = compile(`${encoders}\nclass TestCli {
    async #getHelperPaths() { return { keymint: '/module/keymint' } }
    async #run(command, args) { calls.push({ command, args }); return '{}' }
    #parseSoterLocal(output) { return JSON.parse(output) }
    ${method.getText(cliAst)}
  }\nnew TestCli()`, {
    calls, TextEncoder,
    btoa: value => Buffer.from(value, 'binary').toString('base64'),
  })
  for (const enabled of [true, false]) {
    await client.changeSoterLocal({ action: 'ask_certs', enabled })
    const { command, args } = calls.at(-1)
    assert.equal(command, '/module/keymint')
    assert.equal(args[0], '--webui-set-soter-local-base64')
    assert.deepEqual(JSON.parse(Buffer.from(args[1], 'base64').toString('utf8')),
      { action: 'ask_certs', enabled })
  }
})

test('bulk confirmation only counts targets without existing assignments', () => {
  const state = { value: { apps: { 'com.existing@0': { identity: 'other', cpu_id: 'override' } } } }
  const pending = computedValue('batchPending', {
    props: { batchTargets: ['com.existing@0', 'com.new@0', 'com.system@10'] }, state,
  })
  assert.deepEqual([...pending.value], ['com.new@0', 'com.system@10'])
  assert.equal(state.value.apps['com.existing@0'].identity, 'other')
})

test('bulk submit waits for persistence and keeps dialog open after a failure', async () => {
  const declaration = ast.statements.find(node => ts.isFunctionDeclaration(node) && node.name?.text === 'change')
  const state = { value: { enabled: false, identities: [], apps: {} } }
  const busy = { value: false }
  const error = { value: '' }
  let fail = true
  let closeCount = 0
  let received
  const code = ts.transpileModule(`${declaration.getText(ast)}\nchange`, {
    compilerOptions: { target: ts.ScriptTarget.ES2022 },
  }).outputText
  const change = vm.runInNewContext(code, {
    state, busy, error, pendingDelete: { value: null },
    isDev: () => false, afterPaint: async () => {},
    requestClose: () => { closeCount++ },
    props: { cli: { async changeSoterLocal(value) {
      received = value
      assert.equal(busy.value, true)
      if (fail) throw new Error('identity was deleted')
      return { ...state.value, apps: { 'com.new@0': { identity: value.identity, cpu_id: '' } } }
    } } },
  })
  const request = { action: 'apps', targets: ['com.new@0'], identity: 'selected' }
  await change(request)
  assert.equal(received, request)
  assert.equal(closeCount, 0)
  assert.ok(error.value.includes('identity was deleted'))
  assert.equal(busy.value, false)
  fail = false
  await change(request)
  assert.equal(closeCount, 1)
  assert.equal(state.value.enabled, false)
  assert.equal(state.value.apps['com.new@0'].identity, 'selected')
})
