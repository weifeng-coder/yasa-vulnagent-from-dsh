/** Copy for the YASA vulnerability-scan page. */
import type {} from '@deepseek-ai/dsh-client-ui-slots'

declare module '@deepseek-ai/dsh-client-ui-slots' {
  interface LocaleNamespaceMap {
    /** YASA vulnerability-scan page copy. */
    'yasaScan': ScanKey
  }
}

/** Dictionary namespace owned by this plugin. */
export const NS = 'yasaScan'

/** Chinese copy. */
export const zh = {
  panel: '漏洞扫描',
  title: '仓库漏洞扫描',
  subtitle: '选择 DSH 服务所在机器上的仓库目录，准备防御性源码审查。草稿不会自动发送给模型。',
  target: '目标仓库',
  targetPlaceholder: '尚未选择目录',
  choose: '选择目录',
  prompt: '审查草稿',
  promptHint: '可在这里修改，也可以在聊天输入框里确认后再发送。',
  reset: '按模板重置',
  start: '打开审查会话',
  starting: '正在打开…',
  needPath: '请先选择要扫描的目录',
  failed: '无法打开审查会话',
  hero: '审查仓库',
  draftUnavailable: '无法在新会话中填入草稿',
}

/** English copy. */
export const en = {
  panel: 'Vulnerability scan',
  title: 'Repository vulnerability scan',
  subtitle: 'Choose a repository on the DSH host to prepare a defensive source review. Nothing is sent to the model automatically.',
  target: 'Target repository',
  targetPlaceholder: 'No directory selected',
  choose: 'Choose directory',
  prompt: 'Review draft',
  promptHint: 'Edit here, or review the text in the chat composer before sending.',
  reset: 'Reset to template',
  start: 'Open review session',
  starting: 'Opening…',
  needPath: 'Choose a directory first',
  failed: 'Could not open the review session',
  hero: 'Review repository',
  draftUnavailable: 'Could not fill the new session draft',
}

/** Key union of this namespace. */
export type ScanKey = keyof typeof en
