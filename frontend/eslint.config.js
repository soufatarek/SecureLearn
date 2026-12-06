import js from '@eslint/js'
import react from 'eslint-plugin-react'
import reactHooks from 'eslint-plugin-react-hooks'
import globals from 'globals'
import tseslint from 'typescript-eslint'

const NO_RAW_HTML = 'Raw HTML sinks are banned. Render text, or use <SafeHtml> for sanitised rich text.'
const NO_STORAGE = 'No web storage: the session and refresh token live in HttpOnly cookies and the access token in memory; keep state in memory.'

export default tseslint.config(
  { ignores: ['dist', 'node_modules'] },
  js.configs.recommended,
  ...tseslint.configs.recommended,
  {
    files: ['**/*.{ts,tsx}'],
    languageOptions: { globals: globals.browser },
    plugins: { react, 'react-hooks': reactHooks },
    settings: { react: { version: '18.3' } },
    rules: {
      ...reactHooks.configs.recommended.rules,
      // XSS: no raw HTML injection anywhere (design: "ESLint bans dangerouslySetInnerHTML")
      'react/no-danger': 'error',
      'react/no-danger-with-children': 'error',
      'react/jsx-no-script-url': 'error',
      'react/jsx-no-target-blank': 'error',
      'no-restricted-syntax': [
        'error',
        { selector: "JSXAttribute[name.name='dangerouslySetInnerHTML']", message: NO_RAW_HTML },
        { selector: 'MemberExpression[property.name=/^(innerHTML|outerHTML)$/]', message: NO_RAW_HTML },
        { selector: "CallExpression[callee.property.name='insertAdjacentHTML']", message: NO_RAW_HTML },
        { selector: "CallExpression[callee.object.name='document'][callee.property.name='write']", message: NO_RAW_HTML },
      ],
      'no-restricted-globals': [
        'error',
        { name: 'localStorage', message: NO_STORAGE },
        { name: 'sessionStorage', message: NO_STORAGE },
      ],
      'no-restricted-properties': [
        'error',
        { object: 'window', property: 'localStorage', message: NO_STORAGE },
        { object: 'window', property: 'sessionStorage', message: NO_STORAGE },
      ],
      'no-eval': 'error',
      'no-implied-eval': 'error',
      'no-new-func': 'error',
    },
  },
)
