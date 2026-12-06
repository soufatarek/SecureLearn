import { z } from 'zod'

/** Mirrors the server limits (12-256 chars; the server also checks common/breached passwords). */
const PASSWORD_MIN = 12
const PASSWORD_MAX = 256

const newPassword = z
  .string()
  .min(PASSWORD_MIN, `Use at least ${PASSWORD_MIN} characters.`)
  .max(PASSWORD_MAX, `Use at most ${PASSWORD_MAX} characters.`)

export const loginSchema = z.object({
  email: z.string().trim().min(1, 'Enter your email.').email('Enter a valid email.').max(254),
  password: z.string().min(1, 'Enter your password.').max(PASSWORD_MAX),
  turnstile_token: z.string().max(2048).optional(),
})
export type LoginValues = z.infer<typeof loginSchema>

export const totpSchema = z.object({
  code: z.string().trim().regex(/^\d{6}$/, 'Enter the 6-digit code.'),
})
export type TotpValues = z.infer<typeof totpSchema>

/** A recovery code is shown as XXXX-XXXX-XXXX-XXXX; the server normalises case, spaces and dashes. */
export const recoverySchema = z.object({
  code: z.string().trim().min(1, 'Enter a recovery code.').max(64, 'That is too long for a recovery code.'),
})
export type RecoveryValues = z.infer<typeof recoverySchema>

export const forgotSchema = z.object({
  email: z.string().trim().min(1, 'Enter your email.').email('Enter a valid email.').max(254),
})
export type ForgotValues = z.infer<typeof forgotSchema>

export const resetSchema = z
  .object({ new_password: newPassword, confirm: z.string() })
  .refine((v) => v.new_password === v.confirm, { path: ['confirm'], message: 'Passwords do not match.' })
export type ResetValues = z.infer<typeof resetSchema>

export const changePasswordSchema = z
  .object({
    current_password: z.string().min(1, 'Enter your current password.').max(PASSWORD_MAX),
    new_password: newPassword,
    confirm: z.string(),
  })
  .refine((v) => v.new_password === v.confirm, { path: ['confirm'], message: 'Passwords do not match.' })
export type ChangePasswordValues = z.infer<typeof changePasswordSchema>

export const reauthSchema = z.object({ password: z.string().min(1, 'Enter your password.').max(PASSWORD_MAX) })
export type ReauthValues = z.infer<typeof reauthSchema>

/** Staff binding their first factor also need the code e-mailed by /auth/mfa/enrolment-code/ (SPEC D26). */
const enrolmentCode = z.string().trim().max(128).optional()

export const totpConfirmSchema = totpSchema.extend({ password: reauthSchema.shape.password, enrolment_code: enrolmentCode })
export type TotpConfirmValues = z.infer<typeof totpConfirmSchema>

export const passkeyRegisterSchema = reauthSchema.extend({ enrolment_code: enrolmentCode })
export type PasskeyRegisterValues = z.infer<typeof passkeyRegisterSchema>

export const profileSchema = z.object({
  phone: z.string().trim().max(32, 'At most 32 characters.'),
  address: z.string().trim().max(500, 'At most 500 characters.'),
})
export type ProfileValues = z.infer<typeof profileSchema>
