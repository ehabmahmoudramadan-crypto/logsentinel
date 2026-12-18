import { MiniBar } from '../components/Bits';
import type { LoadedDay, Tally } from '../lib/corpus';
import { num, pct } from '../lib/format';

function DetectorRow({ name, note, tally, caught }: { name: string; note: string; tally: Tally; caught: string }) {
  return (
    <tr>
      <td>
        <span className="detector-name">{name}</span>
        <span className="detector-note">{note}</span>
      </td>
      <td className="mono num">{num(tally.tp)}</td>
      <td className="mono num">{num(tally.fp)}</td>
      <td className="mono num">{num(tally.fn)}</td>
      <td className="mono num strong">{pct(tally.precision)}</td>
      <td className="mono num strong">{pct(tally.recall)}</td>
      <td className="mono num">{pct(tally.f1)}</td>
      <td className="mono num">{caught}</td>
    </tr>
  );
}

export default function ResearchView({ day }: { day: LoadedDay }) {
  const { results, model } = day;
  const names = model.featureNames ?? model.feature_names ?? [];
  const maxWeight = Math.max(...model.coef.map((value) => Math.abs(value)));

  return (
    <div className="view research">
      <header className="view-head">
        <div>
          <h1>Detection evaluation</h1>
          <p className="view-note">
            The same committed corpus scored three ways: ten rules, the exported model, and the two together.{' '}
            {num(results.corpus.events)} events, {num(results.corpus.attack_events)} of them planted attack traffic
            across {results.corpus.campaigns} campaigns. Labels were written by the generator before any detector ran.
            Every figure below is recomputed from the repository on each build.
          </p>
        </div>
      </header>

      <section className="research-block">
        <p className="panel-label">
          Event level
          <span>
            {num(results.corpus.events)} events · {num(results.corpus.attack_events)} positive
          </span>
        </p>
        <div className="panel-body">
          <table className="research-table">
            <thead>
              <tr>
                <th>detector</th>
                <th className="num">tp</th>
                <th className="num">fp</th>
                <th className="num">fn</th>
                <th className="num">precision</th>
                <th className="num">recall</th>
                <th className="num">f1</th>
                <th className="num">campaigns</th>
              </tr>
            </thead>
            <tbody>
              <DetectorRow
                name="Rules"
                note="one pass, ten windowed rules"
                tally={results.rules.event_level}
                caught={`${results.rules.campaign_level.caught}/${results.rules.campaign_level.total}`}
              />
              <DetectorRow
                name="Model"
                note={`logistic regression, threshold ${model.threshold}, pooled over ${results.model.runs} leave-one-out runs`}
                tally={results.model.event_level}
                caught={`${results.model.campaign_level.caught}/${results.model.campaign_level.total}`}
              />
              <DetectorRow
                name="Rules or model"
                note="a union: either one flags the event"
                tally={results.hybrid.event_level}
                caught={`${results.hybrid.campaign_level.caught}/${results.hybrid.campaign_level.total}`}
              />
            </tbody>
          </table>
          <p className="table-note">
            The model row is pooled over {results.model.runs} runs, so a benign event can be counted once per run (
            {results.model.per_run_false_positives} false positives per run on average). It is not comparable to the
            rule row event for event; the campaign column is the fair comparison.
          </p>
        </div>
      </section>

      <section className="research-block">
        <p className="panel-label">
          Campaign by campaign
          <span>{results.corpus.campaigns} planted</span>
        </p>
        <div className="panel-body">
          <table className="research-table">
            <thead>
              <tr>
                <th>campaign</th>
                <th className="num">events</th>
                <th>rules that fired</th>
                <th className="num">rules</th>
                <th className="num">model</th>
                <th className="num">either</th>
                <th className="num">first alert</th>
              </tr>
            </thead>
            <tbody>
              {results.campaigns.map((campaign) => (
                <tr key={campaign.id}>
                  <td>
                    <span className="mono faint">{campaign.id}</span> {campaign.name}
                    <span className="detector-note">{campaign.mitre.join(' · ')}</span>
                  </td>
                  <td className="mono num">{campaign.events}</td>
                  <td className="mono faint">
                    {campaign.rules_fired.length ? campaign.rules_fired.join(', ') : 'none'}
                  </td>
                  <td className="mono num">
                    {campaign.rule_caught}/{campaign.events}
                  </td>
                  <td className="mono num">
                    {campaign.ml_caught}/{campaign.events}
                  </td>
                  <td className="mono num">
                    {campaign.hybrid_caught}/{campaign.events}
                  </td>
                  <td className="mono num">{campaign.first_alert_clock ?? '—'}</td>
                </tr>
              ))}
            </tbody>
          </table>
          <p className="table-note">
            C8 is the interesting row: one guess every fifteen minutes from five rotating addresses. Every rule window
            is shorter than the gap between attempts, so nothing fires. The model sees the six-hour failure count and
            catches all twenty-four events. C3 and C7 are the reverse: a single event each, invisible to a model that
            only knows aggregate shapes, obvious to a rule that knows what a 02:38 role change means.
          </p>
        </div>
      </section>

      <div className="research-stack">
        <section className="research-block">
          <p className="panel-label">
            Rules
            <span>{results.rules.rule_count}</span>
          </p>
          <div className="panel-body">
            <table className="research-table compact">
              <thead>
                <tr>
                  <th>id</th>
                  <th>what it looks for</th>
                  <th className="num">fired</th>
                </tr>
              </thead>
              <tbody>
                {results.rules_table.map((rule) => (
                  <tr key={rule.id}>
                    <td className="mono">{rule.id}</td>
                    <td>
                      {rule.name}
                      <span className="detector-note">
                        {rule.logic} <em>{rule.window}</em> · {rule.source}
                      </span>
                    </td>
                    <td className={`mono num${rule.fired === 0 ? ' faint' : ''}`}>{rule.fired}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>

        <section className="research-block">
          <p className="panel-label">
            Model weights
            <span>
              {model.coef.length} features · threshold {model.threshold}
            </span>
          </p>
          <div className="panel-body">
            <p className="table-note">
              A logistic regression trained in scikit-learn and exported as coefficients, so this page scores an event
              without a server. Positive weights push toward attack.
            </p>
            <ul className="weights">
              {model.coef
                .map((weight, index) => ({ weight, name: names[index] ?? String(index) }))
                .sort((a, b) => Math.abs(b.weight) - Math.abs(a.weight))
                .map((row) => (
                  <li key={row.name}>
                    <span className="mono weight-name">{row.name}</span>
                    <MiniBar value={Math.abs(row.weight)} max={maxWeight} />
                    <span className={`mono weight-value${row.weight < 0 ? ' negative' : ''}`}>
                      {row.weight > 0 ? '+' : ''}
                      {row.weight.toFixed(2)}
                    </span>
                  </li>
                ))}
            </ul>
            <p className="table-note">
              <code>ua_scripted</code> carries the most weight, which is the model's weakness as much as its strength:
              every attacker in this corpus used a scripted client. Rotate the user agent and that weight stops helping.
            </p>
          </div>
        </section>
      </div>

      <section className="research-block">
        <p className="panel-label">
          Threshold sweep
          <span>shipped: {model.threshold}</span>
        </p>
        <div className="panel-body">
          <table className="research-table compact narrow">
            <thead>
              <tr>
                <th className="num">threshold</th>
                <th className="num">precision</th>
                <th className="num">recall</th>
                <th className="num">f1</th>
              </tr>
            </thead>
            <tbody>
              {results.model.sweep.map((row) => (
                <tr key={row.threshold} className={row.threshold === model.threshold ? 'is-current' : ''}>
                  <td className="mono num">{row.threshold.toFixed(2)}</td>
                  <td className="mono num">{pct(row.precision)}</td>
                  <td className="mono num">{pct(row.recall)}</td>
                  <td className="mono num">{pct(row.f1)}</td>
                </tr>
              ))}
            </tbody>
          </table>
          <p className="table-note">
            The shipped threshold maximised F1 on the pooled out-of-fold scores. Moving it trades precision for recall
            along the same curve; no threshold fixes the campaigns the model misses.
          </p>
        </div>
      </section>

      <section className="research-block">
        <p className="panel-label">What would make these numbers wrong</p>
        <div className="panel-body">
          <ol className="limits">
            {results.limits.map((limit) => (
              <li key={limit}>{limit}</li>
            ))}
          </ol>
          <p className="table-note">
            Reproduce all of it: <code>python3 research/generate_corpus.py</code> writes the corpus,{' '}
            <code>npm run features</code> and <code>python3 ml/train.py</code> retrain and re-export the model,{' '}
            <code>npm run research</code> recomputes this page. The TypeScript evaluation and the Python training
            report agree exactly on the pooled confusion matrix ({num(results.model.event_level.tp)} true positives,{' '}
            {num(results.model.event_level.fp)} false positives), which is the check that two implementations of the
            same idea have not drifted apart.
          </p>
        </div>
      </section>
    </div>
  );
}
