import { createServer } from 'node:http'
import { mkdir, readFile, writeFile } from 'node:fs/promises'
import { createHmac, pbkdf2Sync, randomBytes, randomUUID, timingSafeEqual } from 'node:crypto'
import { pathToFileURL } from 'node:url'
import { seedEvents } from './data/events.js'

const PORT = Number(process.env.PORT ?? 5000)
const HOST = process.env.HOST ?? '127.0.0.1'
const DATA_DIR = new URL('../data-store/', import.meta.url)
const TOKEN_TTL_SECONDS = Number(process.env.TOKEN_TTL_SECONDS ?? 7 * 24 * 60 * 60)
const TOKEN_SECRET = process.env.JWT_SECRET ?? 'dev-only-change-this-secret'
const DEFAULT_CORS_ORIGINS = 'http://localhost:5173,http://127.0.0.1:5173,http://localhost:5174,http://127.0.0.1:5174'
const CORS_ORIGINS = (process.env.CORS_ORIGIN ?? DEFAULT_CORS_ORIGINS)
  .split(',')
  .map((origin) => origin.trim())
  .filter(Boolean)

const jsonHeaders = {
  'Content-Type': 'application/json; charset=utf-8',
  'Cache-Control': 'no-store'
}

async function ensureDataDir() {
  await mkdir(DATA_DIR, { recursive: true })
}

async function readJson(fileName, fallback) {
  await ensureDataDir()
  try {
    const text = await readFile(new URL(fileName, DATA_DIR), 'utf8')
    return JSON.parse(text)
  } catch (error) {
    if (error.code === 'ENOENT') return fallback
    throw error
  }
}

async function writeJson(fileName, value) {
  await ensureDataDir()
  await writeFile(new URL(fileName, DATA_DIR), JSON.stringify(value, null, 2))
}

const readUsers = () => readJson('users.json', [])
const writeUsers = (users) => writeJson('users.json', users)
const readCustomEvents = () => readJson('events.json', [])
const writeCustomEvents = (events) => writeJson('events.json', events)
const readRegistrations = () => readJson('registrations.json', [])
const writeRegistrations = (registrations) => writeJson('registrations.json', registrations)

function normalizeEmail(email) {
  return String(email ?? '').trim().toLowerCase()
}

function publicUser(user) {
  return {
    id: user.id,
    name: user.name,
    email: user.email,
    role: user.role,
    createdAt: user.createdAt
  }
}

function hashPassword(password) {
  const salt = randomBytes(16).toString('hex')
  const hash = pbkdf2Sync(String(password), salt, 120000, 32, 'sha256').toString('hex')
  return `${salt}:${hash}`
}

function verifyPassword(password, storedHash) {
  const [salt, hash] = String(storedHash ?? '').split(':')
  if (!salt || !hash) return false

  const candidate = pbkdf2Sync(String(password), salt, 120000, 32, 'sha256')
  const expected = Buffer.from(hash, 'hex')
  return candidate.length === expected.length && timingSafeEqual(candidate, expected)
}

function signTokenPart(value) {
  return Buffer.from(JSON.stringify(value)).toString('base64url')
}

function createToken(user) {
  const now = Math.floor(Date.now() / 1000)
  const header = signTokenPart({ alg: 'HS256', typ: 'JWT' })
  const payload = signTokenPart({
    sub: user.id,
    email: user.email,
    role: user.role,
    iat: now,
    exp: now + TOKEN_TTL_SECONDS
  })
  const unsigned = `${header}.${payload}`
  const signature = createHmac('sha256', TOKEN_SECRET).update(unsigned).digest('base64url')
  return `${unsigned}.${signature}`
}

function verifyToken(token) {
  const parts = String(token ?? '').split('.')
  if (parts.length !== 3) return null

  const [header, payload, signature] = parts
  const unsigned = `${header}.${payload}`
  const expected = createHmac('sha256', TOKEN_SECRET).update(unsigned).digest('base64url')
  const signatureBuffer = Buffer.from(signature)
  const expectedBuffer = Buffer.from(expected)

  if (signatureBuffer.length !== expectedBuffer.length || !timingSafeEqual(signatureBuffer, expectedBuffer)) {
    return null
  }

  try {
    const decoded = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'))
    if (!decoded.exp || decoded.exp < Math.floor(Date.now() / 1000)) return null
    return decoded
  } catch {
    return null
  }
}

function setCorsHeaders(req, res) {
  const requestOrigin = req.headers.origin
  const allowAny = CORS_ORIGINS.includes('*')
  const allowedOrigin = allowAny ? '*' : CORS_ORIGINS.includes(requestOrigin) ? requestOrigin : CORS_ORIGINS[0]

  res.setHeader('Vary', 'Origin')
  res.setHeader('Access-Control-Allow-Origin', allowedOrigin)
  res.setHeader('Access-Control-Allow-Methods', 'GET,POST,PUT,PATCH,DELETE,OPTIONS')
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization')
}

function sendJson(res, statusCode, body) {
  res.writeHead(statusCode, jsonHeaders)
  res.end(JSON.stringify(body))
}

function sendNoContent(res) {
  res.writeHead(204)
  res.end()
}

function readRequestBody(req) {
  return new Promise((resolve, reject) => {
    let raw = ''

    req.on('data', (chunk) => {
      raw += chunk
      if (raw.length > 1024 * 1024) {
        reject(Object.assign(new Error('Request body is too large'), { statusCode: 413 }))
        req.destroy()
      }
    })

    req.on('end', () => {
      if (!raw.trim()) {
        resolve({})
        return
      }

      try {
        resolve(JSON.parse(raw))
      } catch {
        reject(Object.assign(new Error('Invalid JSON body'), { statusCode: 400 }))
      }
    })

    req.on('error', reject)
  })
}

async function authenticate(req) {
  const authHeader = req.headers.authorization ?? ''
  const tokenMatch = authHeader.match(/^Bearer\s+(.+)$/i)
  if (!tokenMatch) return null

  const tokenPayload = verifyToken(tokenMatch[1])
  if (!tokenPayload?.sub) return null

  const users = await readUsers()
  return users.find((user) => user.id === tokenPayload.sub) ?? null
}

async function requireUser(req, res) {
  const user = await authenticate(req)
  if (!user) {
    sendJson(res, 401, { message: 'Authentication required' })
    return null
  }
  return user
}

function requireFields(body, fields) {
  const missing = fields.filter((field) => !String(body[field] ?? '').trim())
  if (missing.length > 0) {
    return `Missing required field${missing.length === 1 ? '' : 's'}: ${missing.join(', ')}`
  }
  return null
}

function registrationCounts(registrations) {
  return registrations.reduce((counts, registration) => {
    counts[registration.eventId] = (counts[registration.eventId] ?? 0) + 1
    return counts
  }, {})
}

async function listEvents() {
  const customEvents = await readCustomEvents()
  const registrations = await readRegistrations()
  const counts = registrationCounts(registrations)

  return [...seedEvents, ...customEvents].map((event) => ({
    ...event,
    registered: Number(event.registered ?? 0) + Number(counts[event.id] ?? 0)
  }))
}

async function findEvent(eventId) {
  const events = await listEvents()
  return events.find((event) => event.id === eventId) ?? null
}

async function handleRegister(req, res) {
  const body = await readRequestBody(req)
  const email = normalizeEmail(body.email)
  const role = String(body.role ?? 'User').trim()
  const missingMessage = requireFields({ ...body, email }, ['name', 'email', 'password'])

  if (missingMessage) {
    sendJson(res, 400, { message: missingMessage })
    return
  }

  if (String(body.password).length < 6) {
    sendJson(res, 400, { message: 'Password must be at least 6 characters long' })
    return
  }

  const users = await readUsers()
  if (users.some((user) => user.email === email)) {
    sendJson(res, 409, { message: 'A user with this email already exists' })
    return
  }

  const user = {
    id: randomUUID(),
    name: String(body.name).trim(),
    email,
    role: role === 'Organizer' ? 'Organizer' : 'User',
    passwordHash: hashPassword(body.password),
    createdAt: new Date().toISOString()
  }

  users.push(user)
  await writeUsers(users)

  sendJson(res, 201, {
    token: createToken(user),
    user: publicUser(user)
  })
}

async function handleLogin(req, res) {
  const body = await readRequestBody(req)
  const email = normalizeEmail(body.email)

  if (!email || !body.password) {
    sendJson(res, 400, { message: 'Email and password are required' })
    return
  }

  const users = await readUsers()
  const user = users.find((entry) => entry.email === email)

  if (!user || !verifyPassword(body.password, user.passwordHash)) {
    sendJson(res, 401, { message: 'Invalid email or password' })
    return
  }

  sendJson(res, 200, {
    token: createToken(user),
    user: publicUser(user)
  })
}

async function handleCreateEvent(req, res) {
  const user = await requireUser(req, res)
  if (!user) return

  if (user.role !== 'Organizer') {
    sendJson(res, 403, { message: 'Only organizers can create events' })
    return
  }

  const body = await readRequestBody(req)
  const missingMessage = requireFields(body, ['title', 'category', 'date', 'time', 'venue', 'city'])

  if (missingMessage) {
    sendJson(res, 400, { message: missingMessage })
    return
  }

  const seats = Number(body.seats ?? body.capacity ?? 100)
  if (!Number.isFinite(seats) || seats < 1) {
    sendJson(res, 400, { message: 'Seats must be a positive number' })
    return
  }

  const event = {
    id: randomUUID(),
    title: String(body.title).trim(),
    category: String(body.category).trim(),
    description: String(body.description ?? '').trim(),
    date: String(body.date).trim(),
    time: String(body.time).trim(),
    venue: String(body.venue).trim(),
    city: String(body.city).trim(),
    organizer: String(body.organizer ?? user.name).trim(),
    price: body.price === 'Paid' ? 'Paid' : 'Free',
    seats,
    registered: 0,
    image: String(body.image ?? 'https://images.unsplash.com/photo-1519389950473-47ba0277781c?auto=format&fit=crop&w=900&q=80').trim(),
    rating: Number(body.rating ?? 4.5),
    tags: Array.isArray(body.tags) && body.tags.length > 0 ? body.tags : [String(body.category).trim()],
    createdBy: user.id,
    createdAt: new Date().toISOString()
  }

  const customEvents = await readCustomEvents()
  customEvents.push(event)
  await writeCustomEvents(customEvents)

  sendJson(res, 201, event)
}

async function handleEventRegistration(req, res, eventId) {
  const user = await requireUser(req, res)
  if (!user) return

  const event = await findEvent(eventId)
  if (!event) {
    sendJson(res, 404, { message: 'Event not found' })
    return
  }

  if (event.registered >= event.seats) {
    sendJson(res, 409, { message: 'This event is already full' })
    return
  }

  const registrations = await readRegistrations()
  const existing = registrations.find((registration) => registration.eventId === eventId && registration.userId === user.id)

  if (existing) {
    sendJson(res, 409, { message: 'You are already registered for this event', registration: existing })
    return
  }

  const registration = {
    id: randomUUID(),
    eventId,
    userId: user.id,
    userName: user.name,
    userEmail: user.email,
    status: 'registered',
    registeredAt: new Date().toISOString(),
    qrPayload: `event:${eventId};user:${user.id}`
  }

  registrations.push(registration)
  await writeRegistrations(registrations)

  sendJson(res, 201, {
    message: 'Registration successful',
    registration,
    event: await findEvent(eventId)
  })
}

async function handleMyRegistrations(req, res) {
  const user = await requireUser(req, res)
  if (!user) return

  const registrations = await readRegistrations()
  const events = await listEvents()
  const userRegistrations = registrations
    .filter((registration) => registration.userId === user.id)
    .map((registration) => ({
      ...registration,
      event: events.find((event) => event.id === registration.eventId) ?? null
    }))

  sendJson(res, 200, { registrations: userRegistrations })
}

async function handleCheckIn(req, res, eventId) {
  const user = await requireUser(req, res)
  if (!user) return

  if (user.role !== 'Organizer') {
    sendJson(res, 403, { message: 'Only organizers can check in attendees' })
    return
  }

  const body = await readRequestBody(req)
  const registrations = await readRegistrations()
  const registration = registrations.find((entry) => {
    if (entry.eventId !== eventId) return false
    if (body.registrationId && entry.id === body.registrationId) return true
    if (body.email && entry.userEmail === normalizeEmail(body.email)) return true
    if (body.userId && entry.userId === body.userId) return true
    if (body.qrPayload && entry.qrPayload === body.qrPayload) return true
    return false
  })

  if (!registration) {
    sendJson(res, 404, { message: 'Registration not found for this event' })
    return
  }

  registration.status = 'checked-in'
  registration.checkedInAt = registration.checkedInAt ?? new Date().toISOString()
  await writeRegistrations(registrations)

  sendJson(res, 200, {
    message: 'Attendee checked in',
    registration
  })
}

async function route(req, res) {
  setCorsHeaders(req, res)

  if (req.method === 'OPTIONS') {
    sendNoContent(res)
    return
  }

  const url = new URL(req.url, `http://${req.headers.host ?? 'localhost'}`)
  const pathname = url.pathname.replace(/\/+$/, '') || '/'

  if (req.method === 'GET' && (pathname === '/' || pathname === '/health')) {
    sendJson(res, 200, { ok: true, service: 'local-event-discovery-backend' })
    return
  }

  if (req.method === 'POST' && pathname === '/register') {
    await handleRegister(req, res)
    return
  }

  if (req.method === 'POST' && pathname === '/login') {
    await handleLogin(req, res)
    return
  }

  if (req.method === 'GET' && pathname === '/profile') {
    const user = await requireUser(req, res)
    if (!user) return
    sendJson(res, 200, { user: publicUser(user) })
    return
  }

  if (req.method === 'GET' && pathname === '/events') {
    sendJson(res, 200, await listEvents())
    return
  }

  if (req.method === 'POST' && pathname === '/events') {
    await handleCreateEvent(req, res)
    return
  }

  const eventMatch = pathname.match(/^\/events\/([^/]+)$/)
  if (req.method === 'GET' && eventMatch) {
    const event = await findEvent(decodeURIComponent(eventMatch[1]))
    if (!event) {
      sendJson(res, 404, { message: 'Event not found' })
      return
    }
    sendJson(res, 200, event)
    return
  }

  const registrationMatch = pathname.match(/^\/events\/([^/]+)\/register$/)
  if (req.method === 'POST' && registrationMatch) {
    await handleEventRegistration(req, res, decodeURIComponent(registrationMatch[1]))
    return
  }

  const checkInMatch = pathname.match(/^\/events\/([^/]+)\/checkin$/)
  if (req.method === 'POST' && checkInMatch) {
    await handleCheckIn(req, res, decodeURIComponent(checkInMatch[1]))
    return
  }

  if (req.method === 'GET' && pathname === '/me/registrations') {
    await handleMyRegistrations(req, res)
    return
  }

  sendJson(res, 404, { message: 'Route not found' })
}

export function createAppServer() {
  return createServer(async (req, res) => {
    try {
      await route(req, res)
    } catch (error) {
      const statusCode = error.statusCode ?? 500
      const message = statusCode === 500 ? 'Internal server error' : error.message
      if (statusCode === 500) console.error(error)
      setCorsHeaders(req, res)
      sendJson(res, statusCode, { message })
    }
  })
}

export function startServer(port = PORT, host = HOST) {
  const server = createAppServer()
  server.listen(port, host, () => {
    console.log(`Backend API running at http://${host}:${port}`)
  })
  return server
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  startServer()
}
