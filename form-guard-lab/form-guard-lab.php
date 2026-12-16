<?php
/**
 * Plugin Name: Form Guard Lab
 * Description: Учебный модуль для выявления и устранения типовых проблем безопасности веб-форм CMS.
 * Version: 1.0.0
 * Requires at least: 6.0
 * Requires PHP: 7.4
 * License: GPL-2.0-or-later
 */
if (!defined('ABSPATH')) { exit; }

final class Form_Guard_Lab {
    const ACTION = 'fgl_submit';
    const MAX_FILE = 2097152;
    const RATE_SECONDS = 60;

    public static function init() {
        add_shortcode('form_guard_lab', array(__CLASS__, 'render_form'));
        add_action('admin_post_nopriv_' . self::ACTION, array(__CLASS__, 'handle'));
        add_action('admin_post_' . self::ACTION, array(__CLASS__, 'handle'));
    }

    public static function render_form() {
        $status = isset($_GET['fgl_status']) ? sanitize_key(wp_unslash($_GET['fgl_status'])) : '';
        $messages = array(
            'sent' => 'Форма отправлена. Если почтовая отправка настроена, уведомление поступит получателю.',
            'invalid' => 'Проверьте обязательные поля и допустимый тип прикреплённого файла.',
            'blocked' => 'Запрос не прошёл проверку безопасности. Повторите попытку позже.'
        );
        ob_start(); ?>
        <section class="fgl-wrap">
          <?php if (isset($messages[$status])) : ?><p class="fgl-notice" role="status"><?php echo esc_html($messages[$status]); ?></p><?php endif; ?>
          <form class="fgl-form" method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>" enctype="multipart/form-data">
            <input type="hidden" name="action" value="<?php echo esc_attr(self::ACTION); ?>">
            <?php wp_nonce_field(self::ACTION, 'fgl_nonce'); ?>
            <p><label>Имя <input name="fgl_name" type="text" maxlength="80" required autocomplete="name"></label></p>
            <p><label>Email <input name="fgl_email" type="email" maxlength="120" required autocomplete="email"></label></p>
            <p><label>Сообщение <textarea name="fgl_message" maxlength="2000" rows="5" required></textarea></label></p>
            <p><label>Вложение (необязательно; JPG, PNG или PDF, до 2 МБ)
              <input name="fgl_file" type="file" accept=".jpg,.jpeg,.png,.pdf"></label></p>
            <div class="fgl-trap" aria-hidden="true"><label>Оставьте поле пустым <input type="text" name="fgl_company" tabindex="-1" autocomplete="off"></label></div>
            <p><button type="submit">Отправить</button></p>
          </form>
        </section>
        <style>
        .fgl-wrap{max-width:680px}.fgl-form{display:grid;gap:12px}.fgl-form label{display:grid;gap:6px;font-weight:600}.fgl-form input,.fgl-form textarea{width:100%;max-width:100%;padding:10px;border:1px solid #9aa8ba;border-radius:6px;font:inherit}.fgl-form button{padding:11px 20px;border:0;border-radius:6px;background:#174ea6;color:#fff;font:inherit;cursor:pointer}.fgl-notice{padding:12px;border-left:4px solid #174ea6;background:#eef4ff}.fgl-trap{position:absolute!important;left:-10000px!important;width:1px;height:1px;overflow:hidden}
        </style>
        <?php return ob_get_clean();
    }

    private static function fail($status = 'blocked') {
        $referer = wp_get_referer();
        $url = $referer ? $referer : home_url('/');
        wp_safe_redirect(add_query_arg('fgl_status', $status, $url));
        exit;
    }

    private static function rate_key() {
        $ip = isset($_SERVER['REMOTE_ADDR']) ? sanitize_text_field(wp_unslash($_SERVER['REMOTE_ADDR'])) : 'unknown';
        return 'fgl_rate_' . hash('sha256', $ip . wp_salt('auth'));
    }

    private static function verify_upload($file) {
        if (empty($file) || !isset($file['error']) || $file['error'] === UPLOAD_ERR_NO_FILE) return '';
        if ($file['error'] !== UPLOAD_ERR_OK || empty($file['tmp_name']) || !is_uploaded_file($file['tmp_name'])) return false;
        if ((int)$file['size'] < 1 || (int)$file['size'] > self::MAX_FILE) return false;
        $allowed = array('jpg' => 'image/jpeg', 'jpeg' => 'image/jpeg', 'png' => 'image/png', 'pdf' => 'application/pdf');
        $checked = wp_check_filetype_and_ext($file['tmp_name'], $file['name'], $allowed);
        if (empty($checked['ext']) || empty($checked['type']) || !in_array($checked['type'], array_values($allowed), true)) return false;
        if (!function_exists('finfo_open')) return false;
        $finfo = finfo_open(FILEINFO_MIME_TYPE);
        if (!$finfo) return false;
        $mime = finfo_file($finfo, $file['tmp_name']);
        finfo_close($finfo);
        if ($mime !== $checked['type']) return false;
        return $checked['type'];
    }

    public static function handle() {
        if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') self::fail();
        if (!isset($_POST['fgl_nonce']) || !wp_verify_nonce(sanitize_text_field(wp_unslash($_POST['fgl_nonce'])), self::ACTION)) self::fail();
        if (!empty($_POST['fgl_company'])) self::fail();
        if (get_transient(self::rate_key())) self::fail();
        set_transient(self::rate_key(), 1, self::RATE_SECONDS);

        $name = isset($_POST['fgl_name']) ? sanitize_text_field(wp_unslash($_POST['fgl_name'])) : '';
        $email = isset($_POST['fgl_email']) ? sanitize_email(wp_unslash($_POST['fgl_email'])) : '';
        $message = isset($_POST['fgl_message']) ? sanitize_textarea_field(wp_unslash($_POST['fgl_message'])) : '';
        if ($name === '' || strlen($name) > 80 || !is_email($email) || strlen($email) > 120 || $message === '' || strlen($message) > 2000) self::fail('invalid');

        $file_type = self::verify_upload($_FILES['fgl_file'] ?? array());
        if ($file_type === false) self::fail('invalid');

        $to = sanitize_email(get_option('admin_email'));
        if (!$to || !is_email($to)) self::fail();
        $body = "Имя: {$name}\nEmail: {$email}\n\nСообщение:\n{$message}";
        $headers = array('Content-Type: text/plain; charset=UTF-8');
        if ($file_type !== '') {
            require_once ABSPATH . 'wp-admin/includes/file.php';
            $upload = wp_handle_upload($_FILES['fgl_file'], array(
                'test_form' => false,
                'mimes' => array('jpg|jpeg' => 'image/jpeg', 'png' => 'image/png', 'pdf' => 'application/pdf')
            ));
            if (isset($upload['error']) || empty($upload['file'])) self::fail('invalid');
            $sent = wp_mail($to, 'Новое сообщение с учебной формы', $body, $headers, array($upload['file']));
            if (file_exists($upload['file'])) wp_delete_file($upload['file']);
        } else {
            $sent = wp_mail($to, 'Новое сообщение с учебной формы', $body, $headers);
        }
        if (!$sent) self::fail();
        self::fail('sent');
    }
}
Form_Guard_Lab::init();
