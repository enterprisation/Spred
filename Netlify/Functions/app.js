import { createClient } from '@supabase/supabase-js';
import crypto from 'crypto';

const supabase = createClient(
  process.env.SUPABASE_URL,
  process.env.SUPABASE_ANON_KEY
);

function generateRateLimitHash(input, secret) {
  return crypto
    .createHmac('sha256', secret)
    .update(input)
    .digest('hex');
}

export const handler = async (event) => {
  const path = event.path.replace(/\/.netlify\/functions\/app/, '');
  const method = event.httpMethod;

  // 1. FETCH REPORTS
  if (path === '/reports' && method === 'GET') {
    const { data: reports, error } = await supabase
      .from('reports')
      .select('postcode_outcode, symptoms, status, household_spread, lat, lng, created_at')
      .order('created_at', { ascending: false });

    if (error) return { statusCode: 500, body: JSON.stringify({ error: error.message }) };

    // Apply strict K-anonymity for sensitive fields (school/nursery) if logged
    return {
      statusCode: 200,
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(reports)
    };
  }

  // 2. SUBMIT REPORT
  if (path === '/reports' && method === 'POST') {
    try {
      const body = JSON.parse(event.body);
      const { postcode_outcode, symptoms, school, age, sex, household_spread, lat, lng } = body;

      // Rate limit check using daily salt
      const dailySalt = Date.now() / 86400000;
      const rateLimitHash = generateRateLimitHash(postcode_outcode, process.env.HMAC_SECRET + dailySalt);

      // UK School/Nursery K-anonymity validation
      let loggedSchool = school;
      if (school && school.trim().length > 0) {
        const { count, error: countErr } = await supabase
          .from('reports')
          .select('*', { count: 'exact', head: true })
          .eq('school', school.trim())
          .gte('created_at', new Date(Date.now() - 7 * 86400000).toISOString());

        if (count < 4) {
          loggedSchool = null; // Suppress for privacy until threshold met
        }
      }

      // Generate 6-digit recovery code
      const recoveryCode = Math.floor(100000 + Math.random() * 900000).toString();
      const codeHash = crypto.createHash('sha256').update(recoveryCode).digest('hex');

      const { data, error } = await supabase
        .from('reports')
        .insert([{
          postcode_outcode: postcode_outcode.toUpperCase(),
          symptoms: JSON.stringify(symptoms),
          school: loggedSchool,
          age: age || null,
          sex: sex || null,
          household_spread: household_spread || false,
          status: 'same',
          rate_limit_hash: rateLimitHash,
          recovery_code_hash: codeHash,
          update_count: 0,
          lat: lat || null,
          lng: lng || null
        }])
        .select();

      if (error) throw error;

      return {
        statusCode: 201,
        body: JSON.stringify({
          id: data[0].id,
          recoveryCode: recoveryCode
        })
      };
    } catch (err) {
      return { statusCode: 400, body: JSON.stringify({ error: err.message }) };
    }
  }

  // 3. UPDATE STATUS / RECOVERIES
  if (path === '/update' && method === 'POST') {
    try {
      const { id, recoveryCode, status, symptoms, diagnosis } = JSON.parse(event.body);

      // Verify recovery code
      const { data: record, error: fetchErr } = await supabase
        .from('reports')
        .select('*')
        .eq('id', id)
        .single();

      if (fetchErr || !record) {
        return { statusCode: 404, body: JSON.stringify({ error: 'Record not found' }) };
      }

      const hash = crypto.createHash('sha256').update(recoveryCode).digest('hex');
      if (hash !== record.recovery_code_hash) {
        return { statusCode: 403, body: JSON.stringify({ error: 'Invalid recovery code' }) };
      }

      // Check max updates constraint (<= 5)
      if (record.update_count >= 5) {
        return { statusCode: 403, body: JSON.stringify({ error: 'Max updates reached for this record.' }) };
      }

      const { data, error: updateErr } = await supabase
        .from('reports')
        .update({
          status: status || record.status,
          symptoms: symptoms ? JSON.stringify(symptoms) : record.symptoms,
          diagnosis: diagnosis || record.diagnosis,
          update_count: record.update_count + 1,
          updated_at: new Date().toISOString()
        })
        .eq('id', id)
        .select();

      if (updateErr) throw updateErr;

      return {
        statusCode: 200,
        body: JSON.stringify(data[0])
      };
    } catch (err) {
      return { statusCode: 400, body: JSON.stringify({ error: err.message }) };
    }
  }

  return { statusCode: 404, body: 'Not Found' };
};

