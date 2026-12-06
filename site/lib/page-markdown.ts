// A page as markdown: what /md/<slug>.md serves and llms-full.txt joins.
import { benchReports, configSchema, rulesCatalogue, type Doc } from './source';
import { benchMarkdown, configMarkdown, rulesMarkdown } from './tables';

export function pageMarkdown(d: Doc): string {
  const parts = [`# ${d.title}`, '', d.body.trim(), ''];
  switch (d.kind) {
    case 'rules':
      parts.push(rulesMarkdown(rulesCatalogue()), '');
      break;
    case 'config':
      parts.push(configMarkdown(configSchema()), '');
      break;
    case 'bench':
      parts.push(benchMarkdown(benchReports()), '');
      break;
    case 'rule':
    case 'markdown':
      break;
  }
  return parts.join('\n');
}
