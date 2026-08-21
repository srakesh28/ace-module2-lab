/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { type Request, type Response, type NextFunction } from 'express'

import * as challengeUtils from '../lib/challengeUtils'
import { challenges } from '../data/datacache'
import * as security from '../lib/insecurity'
import { type Review } from '@juice-shop/data/types'
import * as db from '../data/mongodb'
import * as utils from '../lib/utils'

// Blocking sleep function as in native MongoDB
// @ts-expect-error FIXME Type safety broken for global object
global.sleep = (time: number) => {
  // Ensure that users don't accidentally dos their servers for too long
  if (time > 2000) {
    time = 2000
  }
  const stop = new Date().getTime()
  while (new Date().getTime() < stop + time) {
    ;
  }
}

export function showProductReviews () {
  return (req: Request, res: Response, next: NextFunction) => {
    const rawId = req.params.id
    const cleanId = parseInt(rawId, 10)

    // Check for potential NoSQL/JS injection
    const hasInjection = /sleep/i.test(rawId) || /[|&;{}]/.test(rawId)

    // Measure how long the query takes, to check if there was a nosql dos attack
    const t0 = new Date().getTime()

    if (hasInjection && utils.isChallengeEnabled(challenges.noSqlCommandChallenge)) {
      const match = rawId.match(/sleep\(\s*(\d+)\s*\)/)
      const sleepTime = match ? Math.min(parseInt(match[1], 10), 2000) : 2000
      global.sleep(sleepTime)
      challengeUtils.solveIf(challenges.noSqlCommandChallenge, () => true)
    }

    const queryId = isNaN(cleanId) ? 0 : cleanId

    db.reviewsCollection.find({ $where: 'this.product == ' + queryId }).then((reviews: Review[]) => {
      const t1 = new Date().getTime()
      challengeUtils.solveIf(challenges.noSqlCommandChallenge, () => { return (t1 - t0) > 2000 })
      const user = security.authenticatedUsers.from(req)
      for (let i = 0; i < reviews.length; i++) {
        if (user === undefined || reviews[i].likedBy.includes(user.data.email)) {
          reviews[i].liked = true
        }
      }
      res.json(utils.queryResultToJson(reviews))
    }, () => {
      res.status(400).json({ error: 'Wrong Params' })
    })
  }
}
