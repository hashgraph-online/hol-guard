import { test, expect } from 'bun:test';
import { authorized, convertMessages, convertTools, finishReason, requirePromptable, eventDelta, setModel, WireArguments,
  StreamedArguments, nativeBackend,
  requireTransportSelection, thinkingLevel, promptCacheKey, usageChunk,
  REQUEST_MODEL, THINKING_LEVELS, BACKENDS, keepStreamAlive, roundFailure } from './luna_adapter';

test('tool conversion preserves strictness and the original optional result schema', async () => {
  const parameters = { type: 'object', properties: { data: { type: 'object' },
    error: { type: 'string' } }, required: [], additionalProperties: false };
  for (const strict of [undefined, false, true]) {
    const [tool] = convertTools([{ type: 'function', function: { name: 'yield', parameters,
      ...(strict === undefined ? {} : { strict }) } }]);
    expect(tool.strict).toBe(strict ?? false);
    expect(tool.parameters).toBe(parameters);
    expect(tool.parameters.required).toEqual([]);
    await expect(tool.execute()).rejects.toThrow('cannot execute tools');
  }
  expect(() => convertTools([{ type: 'function', function: { strict: 'false' } }])).toThrow();
  expect(() => convertTools([{ type: 'custom' }])).toThrow();
});

test.skipIf(!process.env.GUARD_GAUNTLET_SDK_ROOT)('pinned Responses encoder keeps non-strict fields optional', async () => {
  const root = process.env.GUARD_GAUNTLET_SDK_ROOT!;
  const entry = Bun.resolveSync('@oh-my-pi/pi-ai', root);
  const { convertOpenAICodexResponsesTools } = await import(
    new URL('./providers/openai-codex-responses.ts', `file://${entry}`).href);
  const parameters = { type: 'object', properties: { data: { type: 'string' },
    error: { type: 'string' } }, required: [], additionalProperties: false };
  for (const strict of [undefined, false, true]) {
    const tools = convertTools([{ type: 'function', function: { name: 'yield', parameters,
      ...(strict === undefined ? {} : { strict }) } }]);
    const [wire] = convertOpenAICodexResponsesTools(tools, {});
    expect(wire.strict).toBe(strict ?? false);
    if (strict) {
      expect(wire.parameters.required).toEqual(['data', 'error']);
      expect(wire.parameters.properties.error.anyOf).toContainEqual({ type: 'null' });
    } else {
      expect(wire.parameters.required).toEqual([]);
      expect(wire.parameters.properties.error.type).toBe('string');
    }
  }
});

test('silent inference emits only SSE comments and releases its heartbeat timer', () => {
  const chunks: string[] = [];
  let tick = () => {};
  let stopped = 0;
  const stop = keepStreamAlive(chunk => chunks.push(new TextDecoder().decode(chunk)),
    () => { throw new Error('Unexpected stream error'); }, callback => {
      tick = callback;
      return () => { stopped++; };
    });
  expect(chunks).toEqual([': native-luna keepalive\n\n']);
  tick();
  expect(chunks).toHaveLength(2);
  expect(chunks.every(chunk => chunk.startsWith(': ') && !chunk.includes('data:'))).toBe(true);
  stop(); stop(); tick();
  expect(stopped).toBe(1);
  expect(chunks).toHaveLength(2);
});

test('a disconnected stream stops its timer and reports the transport failure', () => {
  let tick = () => {};
  let stopped = false;
  let disconnected = false;
  const failure = new Error('closed stream');
  const errors: unknown[] = [];
  const stop = keepStreamAlive(() => { if (disconnected) throw failure; },
    error => errors.push(error), callback => { tick = callback; return () => { stopped = true; }; });
  disconnected = true;
  tick(); tick(); stop();
  expect(stopped).toBe(true);
  expect(errors).toEqual([failure]);
});

test('HTTP headers arrive while inference is silent and later payload bytes remain intact', async () => {
  let release = () => {};
  let stop = () => {};
  const pending = new Promise<void>(resolve => { release = resolve; });
  const payload = new TextEncoder().encode('data: {"literal":"雪\\n"}\n\n');
  const server = Bun.serve({ hostname: '127.0.0.1', port: 0,
    fetch() {
      const stream = new ReadableStream<Uint8Array>({
        start(sink) {
          stop = keepStreamAlive(chunk => sink.enqueue(chunk), error => sink.error(error));
          void pending.then(() => { stop(); sink.enqueue(payload); sink.close(); });
        },
        cancel() { stop(); },
      });
      return new Response(stream, { headers: { 'Content-Type': 'text/event-stream' } });
    },
  });
  try {
    const response = await fetch(`http://127.0.0.1:${server.port}`, { signal: AbortSignal.timeout(2000) });
    const reader = response.body!.getReader();
    expect(new TextDecoder().decode((await reader.read()).value)).toBe(': native-luna keepalive\n\n');
    release();
    expect(Buffer.from((await reader.read()).value!)).toEqual(Buffer.from(payload));
    expect((await reader.read()).done).toBe(true);
  } finally {
    release(); stop(); server.stop(true);
  }
});

test('native streaming tool argument bytes are preserved across arbitrary splits', () => {
  const indices = new Map<number, number>();
  const start = eventDelta({ type: 'toolcall_start', contentIndex: 2,
    partial: { content: [null, null, { type: 'toolCall', id: 'call_native', name: 'bash' }] } }, indices);
  expect(start.tool_calls[0].function.name).toBe('bash');
  const raw = '{ "command" : "printf \\\"雪\\\"", "timeout":120 }';
  const splits = [raw.slice(0, 8), raw.slice(8, 24), raw.slice(24)];
  const delivered = splits.map(delta => eventDelta({ type: 'toolcall_delta',
    contentIndex: 2, delta }, indices).tool_calls[0].function.arguments).join('');
  expect(Buffer.from(delivered)).toEqual(Buffer.from(raw));
});
test('missing tool identity or uncorrelated argument chunks fail closed', () => {
  expect(() => eventDelta({ type: 'toolcall_delta', contentIndex: 1, delta: '{}' }, new Map())).toThrow();
  expect(() => eventDelta({ type: 'toolcall_start', contentIndex: 0,
    partial: { content: [{ type: 'toolCall', name: 'read' }] } }, new Map())).toThrow();
});
test('complete native argument strings without deltas are forwarded without re-encoding', () => {
  const wire = new WireArguments(); const indices = new Map<number, number>();
  const raw = '{  "path": "雪.txt"  }';
  wire.capture({ data: JSON.stringify({ type: 'response.function_call_arguments.done',
    item_id: 'fc_native', arguments: raw }) });
  eventDelta({ type: 'toolcall_start', contentIndex: 1, partial: { content: [null,
    { type: 'toolCall', id: 'call_native|fc_native', name: 'read' }] } }, indices, wire);
  const result = eventDelta({ type: 'toolcall_end', contentIndex: 1,
    toolCall: { id: 'call_native|fc_native', arguments: { path: '雪.txt' } } }, indices, wire);
  expect(result.tool_calls[0].function.arguments).toBe(raw);
});
test('completion emits only missing bytes and rejects disagreement with delivered deltas', () => {
  const wire = new WireArguments(); const indices = new Map([[0, 0]]);
  wire.full.set('fc_native', '{ "path": "a" }');
  eventDelta({ type: 'toolcall_delta', contentIndex: 0, delta: '{ "path":' }, indices, wire);
  expect(eventDelta({ type: 'toolcall_end', contentIndex: 0,
    toolCall: { id: 'call_native|fc_native' } }, indices, wire).tool_calls[0].function.arguments).toBe(' "a" }');
  wire.streamed.set(0, '{"wrong":');
  expect(() => wire.remaining({ contentIndex: 0, toolCall: { id: 'call_native|fc_native' } })).toThrow();
});

test('conversation conversion drops system text, keeps call ids and rejects orphan results', () => {
  setModel({ api: 'openai-codex-responses', provider: 'openai-codex', id: 'gpt-6-luna' });
  const converted = convertMessages([
    { role: 'system', content: 'ignored here' },
    { role: 'user', content: 'go' },
    { role: 'assistant', content: '', tool_calls: [{ id: 'call_1', type: 'function',
      function: { name: 'read', arguments: '{"path":"a"}' } }] },
    { role: 'tool', tool_call_id: 'call_1', content: 'ok' },
  ]);
  expect(converted.map(m => m.role)).toEqual(['user', 'assistant', 'toolResult']);
  expect(converted[1].stopReason).toBe('toolUse');
  expect(converted[2].toolName).toBe('read');
  expect(() => convertMessages([{ role: 'tool', tool_call_id: 'x', content: '' }])).toThrow();
  expect(() => convertMessages([{ role: 'function', content: '' }])).toThrow();
});

test('only the per-run bearer token is authorized', () => {
  const token = 'a'.repeat(32);
  expect(authorized(`Bearer ${token}`, token)).toBe(true);
  for (const header of [null, '', token, `Bearer ${'b'.repeat(32)}`, `Bearer ${token} `, 'Bearer '])
    expect(authorized(header, token)).toBe(false);
  expect(authorized('Bearer ', '')).toBe(false);
});

test('only medium, high or opt-in low thinking levels are accepted', () => {
  expect(thinkingLevel('medium')).toBe('medium');
  expect(thinkingLevel('high')).toBe('high');
  expect(thinkingLevel('low')).toBe('low');
  for (const value of [undefined, '', 'xhigh', 'Medium', ' low'])
    expect(() => thinkingLevel(value)).toThrow('Unsupported Luna thinking level');
});
test('requests must select the adapter model, streaming and the configured effort', () => {
  for (const thinking of THINKING_LEVELS) {
    const body = { model: REQUEST_MODEL, stream: true, reasoning_effort: thinking };
    expect(() => requireTransportSelection(body, thinking)).not.toThrow();
    const other = thinking === 'medium' ? 'high' : 'medium';
    for (const bad of [{ ...body, reasoning_effort: other }, { ...body, reasoning_effort: undefined },
      { ...body, model: 'gpt-6-luna' }, { ...body, stream: false }, null])
      expect(() => requireTransportSelection(bad, thinking)).toThrow('Unexpected transport selection');
  }
});
test('finish reasons map without nesting', () => {
  expect(finishReason('toolUse')).toBe('tool_calls');
  expect(finishReason('length')).toBe('length');
  expect(finishReason('stop')).toBe('stop');
});

test('only a session UUID becomes a prompt cache key', () => {
  const session = '123e4567-e89b-42d3-a456-426614174000';
  expect(promptCacheKey(session)).toBe(session);
  for (const header of [null, '', 'not-a-uuid', session.toUpperCase(), ` ${session}`, `${session}x`])
    expect(promptCacheKey(header)).toBeUndefined();
});

test('pi-ai usage folds cached tokens back into prompt_tokens', () => {
  expect(usageChunk({ input: 100, output: 20, cacheRead: 40, cacheWrite: 10, totalTokens: 170,
    reasoningTokens: 5, cost: { total: 0.01 } })).toEqual({
    prompt_tokens: 150, completion_tokens: 20, total_tokens: 170,
    prompt_tokens_details: { cached_tokens: 40 },
    completion_tokens_details: { reasoning_tokens: 5 } });
  expect(usageChunk({ input: 1, output: 2, cacheRead: 0, cacheWrite: 0, totalTokens: 3 }))
    .toEqual({ prompt_tokens: 1, completion_tokens: 2, total_tokens: 3,
      prompt_tokens_details: { cached_tokens: 0 },
      completion_tokens_details: { reasoning_tokens: 0 } });
});
test('usage without the full counter set is not emitted', () => {
  for (const usage of [undefined, null, 'x', { input: 1 }, { input: 1, output: 2, cacheRead: 0,
    cacheWrite: 0, totalTokens: '3' }, { input: -1, output: 0, cacheRead: 0, cacheWrite: 0,
    totalTokens: 0 }, { input: 1, output: 1, cacheRead: 0, cacheWrite: 0, totalTokens: 2,
    reasoningTokens: -1 }])
    expect(usageChunk(usage)).toBeUndefined();
});

// Needs the pinned SDK; CI does not install it, so this runs only when pointed at one.
test.skipIf(!process.env.GUARD_GAUNTLET_SDK_ROOT)('pinned SDK exposes the Luna model and agent hooks', async () => {
  const root = process.env.GUARD_GAUNTLET_SDK_ROOT!;
  const load = (name: string) => import(Bun.resolveSync(name, root));
  const { Agent } = await load('@oh-my-pi/pi-agent-core');
  const { discoverAuthStorage, ModelRegistry } = await load('@oh-my-pi/pi-coding-agent');
  const registry = new ModelRegistry(await discoverAuthStorage());
  const model = registry.find('openai-codex', 'gpt-6-luna');
  expect(model?.id).toBe('gpt-6-luna');
  const seen: unknown[] = [];
  for (const thinkingLevel of THINKING_LEVELS) {
    const agent = new Agent({ initialState: { model, thinkingLevel, systemPrompt: '', tools: [], messages: [] },
      onSseEvent: (event: unknown) => seen.push(event) });
    expect(agent.state.thinkingLevel).toBe(thinkingLevel);
    expect(typeof agent.prompt).toBe('function');
    expect(typeof agent.abort).toBe('function');
  }
  const devstral = registry.find('mistral', 'devstral-latest');
  expect(devstral?.id).toBe('devstral-latest');
  for (const thinkingLevel of BACKENDS['mistral/devstral-latest']) {
    const agent = new Agent({ initialState: { model: devstral, thinkingLevel, systemPrompt: '', tools: [], messages: [] } });
    expect(agent.state.thinkingLevel).toBe(thinkingLevel);
  }
  expect(typeof registry.resolver).toBe('function');
});

test('a conversation must end with a user or tool message', () => {
  setModel({ api: 'openai-codex-responses', provider: 'openai-codex', id: 'gpt-6-luna' });
  expect(() => requirePromptable(convertMessages([{ role: 'system', content: 's' }]))).toThrow();
  expect(() => requirePromptable(convertMessages([{ role: 'user', content: 'u' },
    { role: 'assistant', content: 'a' }]))).toThrow();
  expect(requirePromptable(convertMessages([{ role: 'user', content: 'u' }])).length).toBe(1);
});

test('listed native backends include GPT-6.1 Sol with medium thinking and Responses SSE', () => {
  expect(nativeBackend(undefined)).toMatchObject({ provider: 'openai-codex', id: 'gpt-6-luna', sse: true });
  const sol = nativeBackend('openai-codex/gpt-6.1-sol');
  expect(sol).toMatchObject({ provider: 'openai-codex', id: 'gpt-6.1-sol', sse: true });
  expect(thinkingLevel('medium', sol.levels)).toBe('medium');
  const devin = nativeBackend('devin/swe-2');
  expect(devin).toMatchObject({ provider: 'devin', id: 'swe-2', sse: false });
  expect(thinkingLevel('high', devin.levels)).toBe('high');
  expect(() => thinkingLevel('max', devin.levels)).toThrow();
  const devstral = nativeBackend('mistral/devstral-latest');
  expect(devstral).toMatchObject({ provider: 'mistral', id: 'devstral-latest', sse: false });
  expect(thinkingLevel('medium', devstral.levels)).toBe('medium');
  expect(() => thinkingLevel('high', devstral.levels)).toThrow();
  expect(() => nativeBackend('mistral/mistral-large-latest')).toThrow('Unsupported native backend');
  expect(() => thinkingLevel('max')).toThrow();
  expect(() => nativeBackend('openrouter/anything')).toThrow('Unsupported native backend');
});

test('a backend without SSE bytes sends its native arguments once, or keeps a complete stream', () => {
  const wire = new StreamedArguments();
  const call = { type: 'toolcall_end', contentIndex: 0, toolCall: { arguments: { command: 'ls' } } };
  expect(wire.remaining(call)).toBe('{"command":"ls"}');
  expect(wire.remaining(call)).toBe('');
  const streamed = new StreamedArguments();
  streamed.streamed.set(1, '{"path":');
  expect(() => streamed.remaining({ ...call, contentIndex: 1 })).toThrow('Incomplete native argument stream');
  expect(() => new StreamedArguments().remaining({ contentIndex: 2, toolCall: { arguments: [] } })).toThrow();
});

test('a failed round names the provider message, bounded, and nothing else when there is none', () => {
  const quota = { type: 'message_end', message: { role: 'assistant', stopReason: 'error',
    errorMessage: '402 monthly included API usage is used up' + 'x'.repeat(400) } };
  const line = roundFailure(new Error('Native inference incomplete'), quota);
  expect(line.startsWith('native round failed: Native inference incomplete: 402 monthly included API usage is used up')).toBe(true);
  expect(line.length).toBe('native round failed: Native inference incomplete: '.length + 300);
  const multiline = { type: 'message_end', message: { errorMessage: '402 quota used up\n' + 'line\n'.repeat(25) } };
  expect(roundFailure(new Error('Native inference incomplete'), multiline)).not.toContain('\n');
  expect(roundFailure(new Error('Native inference incomplete'), multiline)).toContain('402 quota used up line');
  expect(roundFailure(new Error('Backend identity changed'), { type: 'message_update' }))
    .toBe('native round failed: Backend identity changed');
});
