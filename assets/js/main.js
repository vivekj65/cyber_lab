document.addEventListener('DOMContentLoaded', () => {
    // Tab controls logic
    const tabBtns = document.querySelectorAll('.tab-btn');
    const tabPanes = document.querySelectorAll('.tab-pane');

    tabBtns.forEach(btn => {
        btn.addEventListener('click', () => {
            // Get targets
            const targetId = btn.getAttribute('data-tab');
            
            // Remove active classes
            tabBtns.forEach(b => b.classList.remove('active'));
            tabPanes.forEach(p => p.classList.remove('active'));
            
            // Add active class to clicked button
            btn.classList.add('active');
            
            // Add active class to target pane
            const targetPane = document.getElementById(targetId);
            if (targetPane) {
                targetPane.classList.add('active');
            }
        });
    });

    // Automatically check database status on setup pages or prompt
    const securitySelector = document.getElementById('security-level-select');
    if (securitySelector) {
        securitySelector.addEventListener('change', () => {
            const selectedLevel = securitySelector.value;
            // Create hidden form to submit security level change
            const form = document.createElement('form');
            form.method = 'POST';
            form.action = window.location.origin + '/Cyber/security.php';
            
            const levelInput = document.createElement('input');
            levelInput.type = 'hidden';
            levelInput.name = 'security_level';
            levelInput.value = selectedLevel;
            form.appendChild(levelInput);

            const redirectInput = document.createElement('input');
            redirectInput.type = 'hidden';
            redirectInput.name = 'redirect_to';
            redirectInput.value = window.location.href;
            form.appendChild(redirectInput);
            
            document.body.appendChild(form);
            form.submit();
        });
    }
});
