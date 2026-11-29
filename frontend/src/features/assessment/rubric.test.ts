import { describe, expect, it } from 'vitest'
import { parseRubric, scoreWithBreakdown } from './types'

describe('rubric helpers', () => {
  it('parses "Name | points" lines', () => {
    expect(parseRubric('Correctness | 6\n  Style|4  \n')).toEqual([
      { criterion: 'Correctness', max_points: '6' },
      { criterion: 'Style', max_points: '4' },
    ])
    expect(parseRubric('')).toEqual([])
  })

  it('rejects malformed lines', () => {
    for (const bad of ['No points here', '| 5', 'Zero | 0', 'Neg | -1', 'Text | ten']) {
      expect(typeof parseRubric(bad)).toBe('string')
    }
  })

  it('formats a breakdown', () => {
    expect(scoreWithBreakdown('8.50', ['5.50', '3.00'])).toBe('8.50 (5.50 + 3.00)')
    expect(scoreWithBreakdown('7.00', null)).toBe('7.00')
  })
})
