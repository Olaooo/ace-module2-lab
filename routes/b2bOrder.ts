/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import vm from 'node:vm'
import { type Request, type Response, type NextFunction } from 'express'
// @ts-expect-error FIXME due to non-existing type definitions for notevil
import { eval as safeEval } from 'notevil'
import * as acorn from 'acorn'

import * as challengeUtils from '../lib/challengeUtils'
import { challenges } from '../data/datacache'
import * as security from '../lib/insecurity'
import * as utils from '../lib/utils'

function isSafeAST (node: any): boolean {
  if (node == null) return true

  const forbidden = new Set([
    'constructor',
    '__proto__',
    'prototype',
    'process',
    'require',
    'exec',
    'spawn',
    'Function',
    'eval',
    'global',
    'globalThis',
    'window',
    'child_process',
    'mainModule'
  ])

  if (node.type === 'Identifier') {
    if (forbidden.has(node.name)) {
      return false
    }
  }

  if (node.type === 'Literal') {
    if (typeof node.value === 'string') {
      const val = node.value.toLowerCase()
      for (const word of forbidden) {
        if (val.includes(word)) {
          return false
        }
      }
    }
  }

  if (node.type === 'TemplateLiteral') {
    for (const quasis of node.quasis || []) {
      if (quasis.value && typeof quasis.value.cooked === 'string') {
        const val = quasis.value.cooked.toLowerCase()
        for (const word of forbidden) {
          if (val.includes(word)) {
            return false
          }
        }
      }
    }
  }

  if (node.type === 'MemberExpression' && node.computed) {
    if (node.property.type === 'Literal') {
      const propVal = node.property.value
      if (typeof propVal === 'string') {
        const val = propVal.toLowerCase()
        for (const word of forbidden) {
          if (val.includes(word)) {
            return false
          }
        }
      } else if (typeof propVal !== 'number') {
        return false
      }
    } else {
      return false
    }
  }

  for (const key in node) {
    if (Object.prototype.hasOwnProperty.call(node, key)) {
      const child = node[key]
      if (Array.isArray(child)) {
        for (const subChild of child) {
          if (typeof subChild === 'object' && !isSafeAST(subChild)) {
            return false
          }
        }
      } else if (typeof child === 'object' && child !== null) {
        if (!isSafeAST(child)) {
          return false
        }
      }
    }
  }

  return true
}

export function b2bOrder () {
  return ({ body }: Request, res: Response, next: NextFunction) => {
    if (utils.isChallengeEnabled(challenges.rceChallenge) || utils.isChallengeEnabled(challenges.rceOccupyChallenge)) {
      const orderLinesData = body.orderLinesData || ''
      try {
        let parsed: any
        try {
          parsed = acorn.parse(orderLinesData, { ecmaVersion: 2020 })
        } catch (e) {
          try {
            parsed = acorn.parse('(' + orderLinesData + ')', { ecmaVersion: 2020 })
          } catch (e2) {
            // Failed to parse, will let safeEval handle the syntax error
          }
        }

        if (parsed && !isSafeAST(parsed)) {
          throw new Error('Blocked by security policy')
        }

        const sandbox = { safeEval, orderLinesData }
        vm.createContext(sandbox)
        vm.runInContext('safeEval(orderLinesData)', sandbox, { timeout: 2000 })
        res.json({ cid: body.cid, orderNo: uniqueOrderNumber(), paymentDue: dateTwoWeeksFromNow() })
      } catch (err) {
        if (utils.getErrorMessage(err).match(/Script execution timed out.*/) != null) {
          challengeUtils.solveIf(challenges.rceOccupyChallenge, () => { return true })
          res.status(503)
          next(new Error('Sorry, we are temporarily not available! Please try again later.'))
        } else {
          challengeUtils.solveIf(challenges.rceChallenge, () => { return utils.getErrorMessage(err) === 'Infinite loop detected - reached max iterations' })
          next(err)
        }
      }
    } else {
      res.json({ cid: body.cid, orderNo: uniqueOrderNumber(), paymentDue: dateTwoWeeksFromNow() })
    }
  }

  function uniqueOrderNumber () {
    return security.hash(`${(new Date()).toString()}_B2B`)
  }

  function dateTwoWeeksFromNow () {
    return new Date(new Date().getTime() + (14 * 24 * 60 * 60 * 1000)).toISOString()
  }
}
