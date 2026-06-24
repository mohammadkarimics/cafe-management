// Hash password with SHA-256
async function hashPassword(password) {
  const encoder = new TextEncoder();
  const data = encoder.encode(password);
  const hash = await crypto.subtle.digest('SHA-256', data);
  return Array.from(new Uint8Array(hash))
    .map(b => b.toString(16).padStart(2, '0'))
    .join('');
}

// Generate simple JWT
function generateToken(payload) {
  const header = btoa(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
  const body = btoa(JSON.stringify(payload));
  return `${header}.${body}.signature`;
}

export async function onRequestPost(context) {
  try {
    const { phone, password } = await context.request.json();
    
    if (!phone || !password) {
      return new Response(JSON.stringify({ error: 'شماره تلفن و رمز عبور الزامی است' }), {
        status: 400,
        headers: { 'Content-Type': 'application/json' }
      });
    }

    // Find user in database
    const user = await context.env.DB.prepare(
      'SELECT * FROM users WHERE phone = ?'
    ).bind(phone).first();

    if (!user) {
      return new Response(JSON.stringify({ error: 'کاربر یافت نشد' }), {
        status: 404,
        headers: { 'Content-Type': 'application/json' }
      });
    }

    // Check if first login
    if (!user.password_changed) {
      // Verify initial password
      const hashedInput = await hashPassword(password);
      const hashedInitial = await hashPassword(user.initial_password);
      
      if (hashedInput !== hashedInitial) {
        return new Response(JSON.stringify({ error: 'رمز عبور اشتباه است' }), {
          status: 401,
          headers: { 'Content-Type': 'application/json' }
        });
      }

      // First login - need password change
      return new Response(JSON.stringify({
        needPasswordChange: true,
        phone: user.phone,
        name: user.full_name
      }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' }
      });
    }

    // Verify current password
    const hashedInput = await hashPassword(password);
    const hashedCurrent = await hashPassword(user.user_password);
    
    if (hashedInput !== hashedCurrent) {
      return new Response(JSON.stringify({ error: 'رمز عبور اشتباه است' }), {
        status: 401,
        headers: { 'Content-Type': 'application/json' }
      });
    }

    // Generate token
    const token = generateToken({
      phone: user.phone,
      role: user.role,
      name: user.full_name
    });

    return new Response(JSON.stringify({
      success: true,
      token,
      role: user.role,
      name: user.full_name
    }), {
      status: 200,
      headers: { 'Content-Type': 'application/json' }
    });

  } catch (error) {
    return new Response(JSON.stringify({ error: 'خطای سرور' }), {
      status: 500,
      headers: { 'Content-Type': 'application/json' }
    });
  }
}
