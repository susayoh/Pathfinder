import { describe, expect, it } from 'vitest';
import {
  buildChainPrompt,
  isDestructiveCommand,
  LabChainPlanner,
  parseChainSteps,
} from '../../src/lab/chain-planner.js';
import type { LabSessionManager } from '../../src/lab/manager.js';
import type { LabSessionRecord } from '../../src/lab/types.js';

function fakeSession(entries: LabSessionRecord['entries'] = []): LabSessionRecord {
  return {
    id: 'sess-1',
    mode: 'listener',
    status: 'connected',
    scopedHost: '10.129.14.138',
    target: '10.129.14.138',
    port: 4444,
    timeoutSeconds: 300,
    startedAt: new Date().toISOString(),
    durationMs: 0,
    bytesSent: 0,
    bytesReceived: 0,
    commandsSent: 0,
    rejectedConnections: 0,
    entries,
  };
}

function fakeManager(session: LabSessionRecord) {
  const sent: string[] = [];
  const manager = {
    getSession: (id: string) => (id === session.id ? session : null),
    sendCommand: (_id: string, command: string) => {
      sent.push(command);
      const start = command.match(/__PF_CHAIN_START_[a-f0-9]+__/)?.[0] ?? '';
      const end = command.match(/__PF_CHAIN_END_[a-f0-9]+__/)?.[0] ?? '';
      session.entries.push({
        seq: session.entries.length + 1,
        ts: new Date().toISOString(),
        direction: 'rx',
        text: `${start}\nuid=1000(user)\n${end}`,
      });
      return session;
    },
  } as unknown as LabSessionManager;
  return { manager, sent };
}

const brainReply = JSON.stringify([
  {
    title: 'Check current user',
    command: 'id',
    rationale: 'Confirm shell context',
    expectedSignal: 'uid= line',
    risk: 'read-only',
  },
  {
    title: 'Wipe disk',
    command: 'rm -rf /',
    rationale: 'bad idea',
    expectedSignal: 'none',
    risk: 'state-changing',
  },
]);

describe('chain planner parsing', () => {
  it('parses a JSON array of steps', () => {
    const steps = parseChainSteps(brainReply);
    expect(steps).toHaveLength(2);
    expect(steps[0]?.command).toBe('id');
  });

  it('parses fenced JSON with prose around it', () => {
    const steps = parseChainSteps('Here you go:\n```json\n' + brainReply + '\n```');
    expect(steps).toHaveLength(2);
  });

  it('throws on no JSON array', () => {
    expect(() => parseChainSteps('no steps here')).toThrow(/no JSON array/);
  });

  it('prompt includes objective and context', () => {
    const prompt = buildChainPrompt(
      { objective: 'read user flag', reconSummary: '80/http open' },
      5,
    );
    expect(prompt).toContain('read user flag');
    expect(prompt).toContain('80/http open');
  });
});

describe('destructive command guard', () => {
  it('flags destructive patterns', () => {
    expect(isDestructiveCommand('rm -rf /')).toBe(true);
    expect(isDestructiveCommand('shutdown now')).toBe(true);
    expect(isDestructiveCommand('echo x >> /etc/passwd')).toBe(true);
  });

  it('allows ordinary lab commands', () => {
    expect(isDestructiveCommand('id')).toBe(false);
    expect(isDestructiveCommand('cat /home/user/user.txt')).toBe(false);
    expect(isDestructiveCommand('sudo -l')).toBe(false);
  });
});

describe('LabChainPlanner', () => {
  it('proposes, approves, and executes a step with captured output', async () => {
    const session = fakeSession();
    const { manager, sent } = fakeManager(session);
    const planner = new LabChainPlanner(manager, async () => brainReply);
    const plan = await planner.proposePlan('sess-1', { objective: 'user flag' });
    expect(plan.steps).toHaveLength(2);
    expect(plan.steps[0]?.status).toBe('proposed');

    const stepId = plan.steps[0]!.id;
    await expect(planner.executeStep(plan.id, stepId)).rejects.toThrow(/only approved/);

    planner.approveStep(plan.id, stepId);
    const after = await planner.executeStep(plan.id, stepId, { pollMs: 1 });
    expect(after.steps[0]?.status).toBe('executed');
    expect(after.steps[0]?.output).toContain('uid=1000(user)');
    expect(sent).toHaveLength(1);
    expect(after.executedCount).toBe(1);
  });

  it('refuses to approve destructive steps', async () => {
    const session = fakeSession();
    const { manager } = fakeManager(session);
    const planner = new LabChainPlanner(manager, async () => brainReply);
    const plan = await planner.proposePlan('sess-1', { objective: 'x' });
    const bad = plan.steps[1]!;
    expect(() => planner.approveStep(plan.id, bad.id)).toThrow(/destructive/);
    expect(planner.getPlan(plan.id)?.steps[1]?.status).toBe('rejected');
  });

  it('enforces the executed-step budget', async () => {
    const session = fakeSession();
    const { manager } = fakeManager(session);
    const planner = new LabChainPlanner(manager, async () => brainReply);
    const plan = await planner.proposePlan('sess-1', { objective: 'x' }, { budget: 1 });
    const first = plan.steps[0]!;
    planner.approveStep(plan.id, first.id);
    await planner.executeStep(plan.id, first.id, { pollMs: 1 });

    const plan2 = await planner.proposePlan('sess-1', { objective: 'y' }, { budget: 0 });
    // budget clamps to minimum 1
    expect(plan2.budget).toBe(1);
  });

  it('requires a connected session', async () => {
    const session = fakeSession();
    session.status = 'ended';
    const { manager } = fakeManager(session);
    const planner = new LabChainPlanner(manager, async () => brainReply);
    await expect(planner.proposePlan('sess-1', { objective: 'x' })).rejects.toThrow(
      /not connected/,
    );
  });
});
